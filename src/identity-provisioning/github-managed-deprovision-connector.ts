import { z } from "zod";

import {
  type AuthorityIdentity,
  type DesiredProvisioningPlan,
  DesiredProvisioningPlanSchema,
  GitHubLoginSchema,
  GitHubUserIdSchema,
} from "../catalog/identity-authority.ts";
import { runtimeFetch } from "../clients/runtime-fetch.ts";
import type { GitHubIdentitySeedSnapshot } from "../github-access-audit/git-hub-access-audit-client.ts";
import { fetchPort } from "../runtime/fetch-port.ts";
import { providerWrite } from "../runtime/provider-write.ts";
import { sha256 } from "../runtime/sha256.ts";
import {
  identityProvisioningSha256,
  ProviderApplyReceiptSchema,
  providerLifecycleProtocol,
} from "./contracts.ts";
import type {
  IdentityProviderPlanner,
  IdentityProviderPlanningContext,
  ManagedIdentityProviderConnector,
  ProviderApplyReceipt,
  ProviderObservation,
  ProviderPlanningDecision,
  ProviderVerification,
} from "./contracts.ts";
import {
  type IdentityWriteBudget,
  reserveIdentityWriteBudget,
} from "./identity-budget-contracts.ts";
import { protectedIdentityBlocker } from "./protected-identity-blocker.ts";
import {
  resolveUnrecordedGitHubIdentity,
  type UnrecordedGitHubIdentity,
} from "./resolve-unrecorded-git-hub-identity.ts";

const GitHubOrganizationIdSchema = z
  .string()
  .regex(/^[1-9]\d*$/u)
  .brand<"GitHubOrganizationId">();
const GitHubOrganizationLoginSchema = z
  .string()
  .min(1)
  .max(39)
  .regex(/^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9]))*$/u)
  .transform((value) => value.toLowerCase())
  .brand<"GitHubOrganizationLogin">();
const GitHubOrganizationSchema = z.object({
  id: z.number().check(z.int()).positive(),
  login: GitHubOrganizationLoginSchema,
});
const GitHubUserSchema = z.object({
  id: z.number().check(z.int()).positive(),
  login: GitHubLoginSchema,
});
const GitHubMembershipSchema = z.object({
  role: z.enum(["admin", "member"]),
  state: z.enum(["active", "pending"]),
  user: GitHubUserSchema,
});
const GitHubInvitationSchema = z.object({
  id: z.number().check(z.int()).positive(),
  login: GitHubLoginSchema.nullish(),
  email: z.email().nullish(),
  invitee: GitHubUserSchema.nullish(),
});
const GitHubCredentialAuthorizationSchema = z.object({
  "credential_id": z.number().check(z.int()).positive(),
  login: GitHubLoginSchema,
});
const GitHubManagedDeprovisionConfigSchema = z.strictObject({
  organizationId: GitHubOrganizationIdSchema,
  organizationLogin: GitHubOrganizationLoginSchema,
  token: z.string().min(1),
});

type ExecutablePlan = Exclude<DesiredProvisioningPlan, { kind: "blocked" }>;
type ResidualAccess =
  | { readonly detail: string; readonly kind: "unsupported" }
  | { readonly kind: "none" | "outside-collaborator" };
interface GitHubAccount {
  readonly githubLogin: z.output<typeof GitHubLoginSchema>;
  readonly githubUserId: z.output<typeof GitHubUserIdSchema>;
}

export interface GitHubManagedDeprovisionConfig {
  readonly fetchImpl?: typeof fetch;
  readonly identityBudget?: IdentityWriteBudget;
  readonly organizationId: string;
  readonly organizationLogin: string;
  readonly planner: IdentityProviderPlanner;
  readonly readGoogleAuthority: (
    googleUserId: string,
  ) => Promise<AuthorityIdentity | null>;
  readonly readOrganizationIdentities: () => Promise<
    Pick<
      GitHubIdentitySeedSnapshot,
      "errors" | "members" | "samlExternalIdentities"
    >
  >;
  readonly token: string;
}

export class GitHubManagedDeprovisionConnector implements ManagedIdentityProviderConnector {
  readonly protocol = providerLifecycleProtocol({
    authority: "google-workspace",
    execution: "managed",
    managedActions: ["deprovision"],
    providerId: "github",
    verification: "authoritative-readback",
  });
  readonly execution = "managed";
  readonly providerId = "github";
  readonly #fetchImpl: typeof fetch;
  readonly #organizationId: z.output<typeof GitHubOrganizationIdSchema>;
  readonly #organizationLogin: z.output<typeof GitHubOrganizationLoginSchema>;
  readonly #planner: IdentityProviderPlanner;
  readonly #token: string;
  readonly #identityBudget: IdentityWriteBudget | undefined;
  readonly #readGoogleAuthority: GitHubManagedDeprovisionConfig["readGoogleAuthority"];
  readonly #readOrganizationIdentities: GitHubManagedDeprovisionConfig["readOrganizationIdentities"];

  constructor(rawConfig: GitHubManagedDeprovisionConfig) {
    const config = GitHubManagedDeprovisionConfigSchema.parse({
      organizationId: rawConfig.organizationId,
      organizationLogin: rawConfig.organizationLogin,
      token: rawConfig.token,
    });
    this.#fetchImpl = fetchPort(rawConfig.fetchImpl ?? runtimeFetch);
    this.#organizationId = config.organizationId;
    this.#organizationLogin = config.organizationLogin;
    this.#planner = rawConfig.planner;
    this.#token = config.token;
    this.#identityBudget = rawConfig.identityBudget;
    this.#readGoogleAuthority = rawConfig.readGoogleAuthority;
    this.#readOrganizationIdentities = rawConfig.readOrganizationIdentities;
  }

  async observe(subject: AuthorityIdentity): Promise<ProviderObservation> {
    await this.#assertOrganizationPin();
    if (
      subject.github.kind === "unlinked" &&
      subject.lifecycle.kind !== "active"
    ) {
      const identity = await this.#unrecordedIdentity(subject);
      if (identity.kind === "none")
        return { kind: "absent", providerId: this.providerId };
      if (identity.kind === "unattributed")
        return {
          detail: identity.detail,
          kind: "unsupported",
          providerId: this.providerId,
        };
      return this.#observeAccount(withGitHubIdentity(subject, identity));
    }
    return this.#observeAccount(subject);
  }

  async #unrecordedIdentity(
    subject: AuthorityIdentity,
  ): Promise<UnrecordedGitHubIdentity> {
    const [identities, outsideCollaborators, invitations] = await Promise.all([
      this.#readOrganizationIdentities(),
      this.#outsideCollaborators(),
      this.#invitations(),
    ]);
    if (identities.errors.length > 0)
      throw new Error("github_identity_inventory_incomplete");
    return resolveUnrecordedGitHubIdentity(subject, {
      invitations,
      members: identities.members,
      outsideCollaborators,
      samlExternalIdentities: identities.samlExternalIdentities,
    });
  }

  async #observeAccount(
    subject: AuthorityIdentity,
  ): Promise<ProviderObservation> {
    if (subject.github.kind !== "verified") {
      return {
        detail: "Google authority has no verified immutable GitHub identity",
        kind: "unsupported",
        providerId: this.providerId,
      };
    }
    const expected = {
      githubLogin: subject.github.githubLogin,
      githubUserId: subject.github.githubUserId,
      providerId: this.providerId,
    } as const;
    const account = await this.#getUser(expected.githubLogin);
    if (
      account.githubLogin !== expected.githubLogin ||
      account.githubUserId !== expected.githubUserId
    ) {
      return {
        candidates: [account],
        kind: "ambiguous",
        providerId: this.providerId,
      };
    }
    const membership = await this.#getMembership(expected.githubLogin);
    if (membership === null) {
      const residual = await this.#residualAccess(subject);
      if (residual.kind === "unsupported") {
        return {
          kind: "unsupported",
          detail: residual.detail,
          providerId: this.providerId,
        };
      }
      if (residual.kind === "outside-collaborator") {
        return {
          account: expected,
          kind: "present",
          providerId: this.providerId,
        };
      }
      const credentialIds = await this.#credentialIds(expected.githubLogin);
      if (credentialIds.length === 0)
        return { kind: "absent", providerId: this.providerId };
      // Membership removal leaves SSO credential authorizations that revive on re-entry.
      return {
        account: expected,
        kind: "present",
        providerId: this.providerId,
      };
    }
    if (membership.role !== "member" && subject.lifecycle.kind !== "active")
      throw new GitHubUnsafeMutationError();
    if (
      membership.user.login !== expected.githubLogin ||
      String(membership.user.id) !== expected.githubUserId
    ) {
      return {
        candidates: [
          {
            githubLogin: membership.user.login,
            githubUserId: GitHubUserIdSchema.parse(String(membership.user.id)),
            providerId: this.providerId,
          },
        ],
        kind: "ambiguous",
        providerId: this.providerId,
      };
    }
    if (membership.role !== "member") {
      return {
        detail:
          "Active organization administrators are outside managed deprovisioning",
        kind: "unsupported",
        providerId: this.providerId,
      };
    }
    return { account: expected, kind: "present", providerId: this.providerId };
  }

  async plan(
    subject: AuthorityIdentity,
    observation: ProviderObservation,
    context?: IdentityProviderPlanningContext,
  ): Promise<ProviderPlanningDecision> {
    const planned =
      subject.github.kind === "unlinked" &&
      subject.lifecycle.kind !== "active" &&
      observation.kind === "present" &&
      observation.account.providerId === "github"
        ? withGitHubIdentity(subject, observation.account)
        : subject;
    const decision = await this.#planner.plan(planned, observation, context);
    if (decision.kind !== "provision") return decision;
    return blocked(
      subject,
      "This managed connector never provisions or mutates active subjects",
    );
  }

  async apply(
    rawPlan: ExecutablePlan,
    beforeDispatch: () => Promise<void>,
  ): Promise<ProviderApplyReceipt> {
    const plan = DesiredProvisioningPlanSchema.parse(rawPlan);
    if (
      plan.kind !== "deprovision" ||
      plan.target.providerId !== this.providerId ||
      protectedIdentityBlocker(plan.subject) !== undefined
    )
      throw new GitHubUnsafeMutationError();
    if (!planMatchesAuthority(plan)) throw new GitHubIdentityMismatchError();
    const observation = await this.observe(plan.subject);
    if (observation.kind === "absent")
      return receiptFor(plan, this.#organizationId);
    if (
      observation.kind !== "present" ||
      observation.account.providerId !== this.providerId ||
      observation.account.githubLogin !== plan.target.githubLogin ||
      observation.account.githubUserId !== plan.target.githubUserId
    ) {
      throw new GitHubIdentityMismatchError();
    }

    return this.#removeMembership(plan, beforeDispatch);
  }

  async recover(plan: ExecutablePlan): Promise<ProviderVerification> {
    // Recovery is read-only. A timed-out DELETE does not authorize another write.
    if (plan.kind !== "deprovision")
      return { kind: "mismatch", errorCode: "github_unsafe_mutation" };
    return this.verify(plan, receiptFor(plan, this.#organizationId));
  }

  async verify(
    plan: ExecutablePlan,
    rawReceipt: ProviderApplyReceipt,
  ): Promise<ProviderVerification> {
    if (
      plan.kind !== "deprovision" ||
      plan.target.providerId !== this.providerId
    ) {
      return { errorCode: "github_unsafe_mutation", kind: "mismatch" };
    }
    if (!planMatchesAuthority(plan)) {
      return {
        errorCode: "github_authority_target_mismatch",
        kind: "mismatch",
      };
    }
    const receipt = ProviderApplyReceiptSchema.parse(rawReceipt);
    if (
      receipt.idempotencyKey !== plan.idempotencyKey ||
      receipt.providerReceiptId !==
        providerReceiptId(plan, this.#organizationId)
    ) {
      return { errorCode: "github_receipt_mismatch", kind: "mismatch" };
    }
    const observation = await this.observe(plan.subject);
    if (observation.kind !== "absent") {
      return {
        errorCode: "github_deprovision_readback_mismatch",
        kind: "mismatch",
      };
    }
    return {
      kind: "verified",
      resultHash: await verifiedResultHash(plan, this.#organizationId),
    };
  }

  async #removeMembership(
    plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
    beforeDispatch: () => Promise<void>,
  ): Promise<ProviderApplyReceipt> {
    if (plan.target.providerId !== "github")
      throw new GitHubUnsafeMutationError();
    await reserveIdentityWriteBudget(
      this.#identityBudget,
      plan.subject.googleUserId,
    );
    const current = await this.observe(plan.subject);
    if (current.kind === "absent")
      return receiptFor(plan, this.#organizationId);
    if (
      current.kind !== "present" ||
      current.account.providerId !== "github" ||
      current.account.githubLogin !== plan.target.githubLogin ||
      current.account.githubUserId !== plan.target.githubUserId
    ) {
      throw new GitHubIdentityMismatchError();
    }
    await this.#assertGoogleAuthority(plan);
    await beforeDispatch();
    const login = plan.target.githubLogin;
    const outcome = await providerWrite(async () => {
      await this.#delete(
        this.#membershipUrl(login),
        "github_membership_delete",
      );
      const collaborators = await this.#outsideCollaborators();
      if (collaborators.some((actor) => sameAccount(actor, plan.target)))
        await this.#delete(
          `${this.#organizationUrl()}/outside_collaborators/${encodeURIComponent(login)}`,
          "github_outside_collaborator_delete",
        );
      const credentialIds = await this.#credentialIds(login);
      await Promise.all(
        credentialIds.map(async (id) =>
          this.#delete(
            `${this.#credentialAuthorizationsUrl()}/${String(id)}`,
            "github_credential_authorization_delete",
          ),
        ),
      );
    });

    let readback: ProviderObservation;
    try {
      readback = await this.observe(plan.subject);
    } catch (readbackFailure) {
      if (outcome.kind === "acknowledged")
        throw normalizeError(readbackFailure);
      throw ambiguousMutationError(outcome.error, readbackFailure);
    }
    if (readback.kind === "absent")
      return receiptFor(plan, this.#organizationId);
    if (outcome.kind === "uncertain") throw outcome.error;
    throw new GitHubReadbackMismatchError();
  }

  async #delete(url: string, failure: string): Promise<void> {
    const response = await this.#fetchImpl(url, {
      headers: this.#headers(),
      method: "DELETE",
    });
    await response.body?.cancel();
    if (response.status !== 204 && response.status !== 404)
      throw new Error(`${failure}_http_${String(response.status)}`);
  }

  async #credentialIds(
    login: z.output<typeof GitHubLoginSchema>,
  ): Promise<number[]> {
    const authorizations = await this.#listResidualSurface(
      `${this.#credentialAuthorizationsUrl()}?login=${encodeURIComponent(login)}`,
      GitHubCredentialAuthorizationSchema,
    );
    return authorizations
      .filter((authorization) => authorization.login === login)
      .map((authorization) => authorization["credential_id"]);
  }

  async #assertGoogleAuthority(
    plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
  ): Promise<void> {
    if (plan.target.providerId !== "github")
      throw new GitHubUnsafeMutationError();
    // The provider and budget reads can race a Google reactivation or identity remapping.
    // Refresh the immutable Google subject at the last boundary before the write.
    const current = await this.#readGoogleAuthority(plan.subject.googleUserId);
    const authority =
      current === null ? null : await this.#withCurrentIdentity(current);
    if (
      authority?.googleUserId !== plan.subject.googleUserId ||
      authority.primaryEmail !== plan.subject.primaryEmail ||
      authority.lifecycle.kind === "active" ||
      protectedIdentityBlocker(authority) !== undefined ||
      authority.github.kind !== "verified" ||
      authority.github.githubUserId !== plan.target.githubUserId ||
      authority.github.githubLogin !== plan.target.githubLogin
    ) {
      throw new Error("github_deprovision_google_authority_changed");
    }
  }

  async #withCurrentIdentity(
    authority: AuthorityIdentity,
  ): Promise<AuthorityIdentity> {
    if (
      authority.github.kind !== "unlinked" ||
      authority.lifecycle.kind === "active"
    )
      return authority;
    const identity = await this.#unrecordedIdentity(authority);
    return identity.kind === "account"
      ? withGitHubIdentity(authority, identity)
      : authority;
  }

  async #assertOrganizationPin(): Promise<void> {
    const response = await this.#fetchImpl(
      `https://api.github.com/orgs/${encodeURIComponent(this.#organizationLogin)}`,
      { headers: this.#headers() },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(
        `github_organization_observation_http_${String(response.status)}`,
      );
    }
    const organization = GitHubOrganizationSchema.parse(await response.json());
    if (
      String(organization.id) !== this.#organizationId ||
      organization.login !== this.#organizationLogin
    ) {
      throw new GitHubOrganizationPinMismatchError();
    }
  }

  async #getUser(login: z.output<typeof GitHubLoginSchema>) {
    const response = await this.#fetchImpl(
      `https://api.github.com/users/${encodeURIComponent(login)}`,
      {
        headers: this.#headers(),
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(
        `github_user_observation_http_${String(response.status)}`,
      );
    }
    const user = GitHubUserSchema.parse(await response.json());
    return {
      githubLogin: user.login,
      githubUserId: GitHubUserIdSchema.parse(String(user.id)),
      providerId: this.providerId,
    } as const;
  }

  async #getMembership(login: z.output<typeof GitHubLoginSchema>) {
    const response = await this.#fetchImpl(this.#membershipUrl(login), {
      headers: this.#headers(),
    });
    if (response.status === 404) {
      await response.body?.cancel();
      return null;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(
        `github_membership_observation_http_${String(response.status)}`,
      );
    }
    return GitHubMembershipSchema.parse(await response.json());
  }

  async #outsideCollaborators() {
    return this.#listResidualSurface(
      `${this.#organizationUrl()}/outside_collaborators`,
      GitHubUserSchema,
    );
  }

  async #invitations() {
    return this.#listResidualSurface(
      `${this.#organizationUrl()}/invitations`,
      GitHubInvitationSchema,
    );
  }

  async #residualAccess(subject: AuthorityIdentity): Promise<ResidualAccess> {
    if (subject.github.kind !== "verified")
      throw new GitHubIdentityMismatchError();
    const identity = subject.github;
    const [collaborators, invitations] = await Promise.all([
      this.#outsideCollaborators(),
      this.#invitations(),
    ]);
    const collaborator = collaborators.find(
      ({ id, login }) =>
        String(id) === identity.githubUserId || login === identity.githubLogin,
    );
    if (collaborator !== undefined && !sameAccount(collaborator, identity)) {
      return {
        detail:
          "A GitHub outside collaborator matches only part of the recorded identity",
        kind: "unsupported",
      };
    }
    const emails = new Set(
      [subject.primaryEmail, ...(subject.aliases ?? [])].map((email) =>
        email.toLowerCase(),
      ),
    );
    if (
      invitations.some(
        ({ login, email, invitee }) =>
          login === identity.githubLogin ||
          invitee?.login === identity.githubLogin ||
          String(invitee?.id) === identity.githubUserId ||
          (email != null && emails.has(email.toLowerCase())),
      )
    ) {
      return {
        detail:
          "A pending GitHub organization invitation remains; cancellation is required before offboarding is complete.",
        kind: "unsupported",
      };
    }
    if (
      invitations.some(
        ({ login, email, invitee }) =>
          login == null && email == null && invitee == null,
      )
    ) {
      throw new Error("github_invitation_identity_unresolved");
    }
    return {
      kind: collaborator === undefined ? "none" : "outside-collaborator",
    };
  }

  async #listResidualSurface<T>(
    url: string,
    schema: z.ZodType<T>,
  ): Promise<T[]> {
    const items: T[] = [];
    for (let page = 1; page <= 10; page += 1) {
      // eslint-disable-next-line no-await-in-loop -- Bounded serial pagination must prove complete inventory before absence.
      const response = await this.#fetchImpl(
        `${url}${url.includes("?") ? "&" : "?"}per_page=100&page=${String(page)}`,
        {
          headers: this.#headers(),
          signal: AbortSignal.timeout(10_000),
        },
      );
      if (!response.ok) {
        // eslint-disable-next-line no-await-in-loop -- Dispose the failed page before surfacing the incomplete inventory.
        await response.body?.cancel();
        throw new Error(
          `github_residual_access_inventory_http_${String(response.status)}`,
        );
      }
      // eslint-disable-next-line no-await-in-loop -- Each page must validate before the next request.
      const batch = z.array(schema).parse(await response.json());
      items.push(...batch);
      if (
        batch.length < 100 &&
        !(response.headers.get("link") ?? "").includes('rel="next"')
      )
        return items;
    }
    throw new Error("github_residual_access_inventory_page_limit");
  }

  #headers(): HeadersInit {
    return {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${this.#token}`,
      "user-agent": "sarj-identity-provisioning",
      "x-github-api-version": "2022-11-28",
    };
  }

  #organizationUrl(): string {
    return `https://api.github.com/orgs/${encodeURIComponent(this.#organizationLogin)}`;
  }

  #credentialAuthorizationsUrl(): string {
    return `${this.#organizationUrl()}/credential-authorizations`;
  }

  #membershipUrl(login: z.output<typeof GitHubLoginSchema>): string {
    return `${this.#organizationUrl()}/memberships/${encodeURIComponent(login)}`;
  }
}

export class GitHubOrganizationPinMismatchError extends Error {
  constructor() {
    super("github_organization_pin_mismatch");
    this.name = "GitHubOrganizationPinMismatchError";
  }
}

export class GitHubIdentityMismatchError extends Error {
  constructor() {
    super("github_identity_mismatch");
    this.name = "GitHubIdentityMismatchError";
  }
}

export class GitHubUnsafeMutationError extends Error {
  constructor() {
    super("github_deprovision_only_connector_rejected_mutation");
    this.name = "GitHubUnsafeMutationError";
  }
}

export class GitHubReadbackMismatchError extends Error {
  constructor() {
    super("github_deprovision_readback_mismatch");
    this.name = "GitHubReadbackMismatchError";
  }
}

function blocked(
  subject: AuthorityIdentity,
  detail: string,
): ProviderPlanningDecision {
  return DesiredProvisioningPlanSchema.parse({
    blockers: [{ code: "safety-policy", detail }],
    kind: "blocked",
    subject,
  });
}

function sameAccount(
  actor: z.output<typeof GitHubUserSchema>,
  account: ExecutablePlan["target"] | GitHubAccount,
): boolean {
  return (
    "githubUserId" in account &&
    String(actor.id) === account.githubUserId &&
    actor.login === account.githubLogin
  );
}

function withGitHubIdentity(
  subject: AuthorityIdentity,
  { githubLogin, githubUserId }: GitHubAccount,
): AuthorityIdentity {
  return {
    ...subject,
    github: {
      githubLogin,
      githubUserId,
      kind: "verified",
      verifiedAt: subject.observedAt,
    },
  };
}

function planMatchesAuthority(
  plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
): boolean {
  return (
    plan.target.providerId === "github" &&
    plan.subject.github.kind === "verified" &&
    plan.subject.github.githubLogin === plan.target.githubLogin &&
    plan.subject.github.githubUserId === plan.target.githubUserId
  );
}

function providerReceiptId(
  plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
  organizationId: string,
): string {
  if (plan.target.providerId !== "github")
    throw new GitHubUnsafeMutationError();
  return `github:${organizationId}:${plan.target.githubUserId}:absent`;
}

function receiptFor(
  plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
  organizationId: string,
): ProviderApplyReceipt {
  return ProviderApplyReceiptSchema.parse({
    idempotencyKey: plan.idempotencyKey,
    providerReceiptId: providerReceiptId(plan, organizationId),
  });
}

async function verifiedResultHash(
  plan: Extract<ExecutablePlan, { kind: "deprovision" }>,
  organizationId: string,
): Promise<ReturnType<typeof identityProvisioningSha256>> {
  const canonical = JSON.stringify({
    githubUserId:
      plan.target.providerId === "github" ? plan.target.githubUserId : null,
    organizationId,
    organizationState: "absent",
    provider: "github",
  });
  return identityProvisioningSha256(await sha256(canonical));
}

function ambiguousMutationError(
  writeFailure: unknown,
  readbackFailure: unknown,
): Error {
  return new Error("github_deprovision_write_and_readback_failed", {
    cause: new AggregateError(
      [normalizeError(writeFailure), normalizeError(readbackFailure)],
      "github_deprovision_write_and_readback_failures",
    ),
  });
}

function normalizeError(error: unknown): Error {
  return error instanceof Error
    ? error
    : new Error("unknown_github_deprovision_failure");
}
