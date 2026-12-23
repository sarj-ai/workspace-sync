import { z } from "zod";

import { GitHubLoginSchema } from "../catalog/identity-authority.ts";
import { runtimeFetch } from "../clients/runtime-fetch.ts";
import {
  type ResourceLeaseRepository,
  resourceLeaseKey,
  withResourceLease,
} from "../identity-sync/resource-lease.ts";
import { sha256Hex } from "../operations/canonical.ts";
import { OperationKernel } from "../operations/kernel.ts";
import { defineOperation, OperationRegistry } from "../operations/registry.ts";
import { fetchPort } from "../runtime/fetch-port.ts";
import { providerWrite } from "../runtime/provider-write.ts";

const OPERATION = "github-credential-cleanup";
const PAGE_SIZE = 100;
const MAX_PAGES = 100;
const REQUEST_TIMEOUT_MS = 10_000;
const ConfigSchema = z.strictObject({
  organizationId: z.string().regex(/^[1-9]\d*$/u),
  organizationLogin: GitHubLoginSchema,
  signingKey: z.string().min(32),
  token: z.string().min(1),
});
const OrganizationSchema = z.object({
  id: z.number().check(z.int()).positive(),
  login: GitHubLoginSchema,
});
const ActorSchema = z.object({ login: GitHubLoginSchema });
const AuthorizationSchema = ActorSchema.extend({
  "credential_id": z.number().check(z.int()).positive(),
});
const TargetSchema = z.strictObject({
  credentialId: z.number().check(z.int()).positive(),
  login: GitHubLoginSchema,
});
type Target = z.output<typeof TargetSchema>;

export interface GitHubCredentialCleanupConfig {
  readonly enabled: boolean;
  readonly organizationId: string;
  readonly organizationLogin: string;
  readonly signingKey: string;
  readonly token: string;
}

export interface GitHubCredentialCleanupDependencies {
  readonly fetchImpl?: typeof fetch;
  readonly leases: ResourceLeaseRepository;
}

export type GitHubCredentialCleanupResult =
  | { readonly kind: "disabled" | "busy" }
  | {
      readonly kind: "completed";
      readonly planHash: string;
      readonly revoked: number;
      readonly remaining: number;
    };

/*
 * Called by the host's existing Workspace Sync tick. Each signed batch revokes
 * at most 100 SSO authorizations whose owners are neither organization members
 * nor outside collaborators. Complete inventories, a tenant pin, a resource
 * lease, fresh access checks and authoritative readback guard every deletion.
 * Only logins and credential IDs enter plans; credential material is discarded.
 */
export async function runScheduledGitHubCredentialCleanup(
  rawConfig: GitHubCredentialCleanupConfig,
  dependencies: GitHubCredentialCleanupDependencies,
): Promise<GitHubCredentialCleanupResult> {
  if (!rawConfig.enabled) return { kind: "disabled" };
  const { enabled: _enabled, ...input } = rawConfig;
  const config = ConfigSchema.parse(input);
  const execution = await withResourceLease(
    dependencies.leases,
    resourceLeaseKey(
      `identity-sync/github-credentials:${config.organizationId}`,
    ),
    15 * 60_000,
    async (lease) => {
      const client = new CredentialCleanupClient(
        config,
        dependencies.fetchImpl ?? runtimeFetch,
        async () =>
          dependencies.leases.assertActive(lease, REQUEST_TIMEOUT_MS * 2),
      );
      const operation = defineOperation({
        name: OPERATION,
        policyVersion: "1",
        inputSchema: z.strictObject({}),
        detailsSchema: TargetSchema,
        metadata: {
          destructive: true,
          execution: "sync",
          requiredRole: "admin",
          requiredScope: "workspace-directory:apply",
          risk: "high",
          sourceSystems: ["github"],
          summary:
            "Revoke SSO authorizations held by former organization participants",
          supportsApply: true,
          supportsPlan: true,
          targetSystems: ["github"],
        },
        buildPlan: async () => {
          const inventory = await client.capture();
          return {
            applicable: true,
            changes: inventory.orphans.slice(0, 100).map((target) => ({
              actionId: `revoke:${String(target.credentialId)}`,
              after: null,
              before: target,
              details: target,
              display: "Revoke a former participant's SSO authorization",
              kind: "remove" as const,
              reason: "Owner is neither a member nor an outside collaborator",
              resource: {
                id: String(target.credentialId),
                type: "github-sso-authorization",
              },
              risk: "high" as const,
            })),
            diagnostics: [],
            sourceFingerprints: await client.fingerprints(inventory.keep),
          };
        },
        readSourceFingerprints: async () =>
          client.fingerprints(await client.retainedLogins()),
        readManagedSlice: async (change) => client.readTarget(change.details),
        applyChange: async (change) => client.revoke(change.details),
      });
      const kernel = new OperationKernel({
        registry: new OperationRegistry([operation]),
        signingKey: config.signingKey,
      });
      const context = {
        actor: {
          authorizationScope: "workspace-directory:apply",
          id: "scheduled:workspace-directory",
        },
        environment: "production",
      };
      const signedPlan = await kernel.plan({
        ...context,
        input: {},
        operation: OPERATION,
      });
      const result = await kernel.apply(
        {
          confirmPlanHash: signedPlan.plan.planHash,
          riskAcknowledged: true,
          signedPlan,
        },
        context,
      );
      if (result.state !== "applied" && result.state !== "noop")
        throw new Error(`github_credential_cleanup_${result.state}`);
      const remaining = await client.capture();
      return {
        planHash: result.planHash,
        revoked: result.actions.filter(({ state }) => state === "applied")
          .length,
        remaining: remaining.orphans.length,
      };
    },
  );
  return execution.kind === "busy"
    ? execution
    : { kind: "completed", ...execution.result };
}

class CredentialCleanupClient {
  readonly #config: z.output<typeof ConfigSchema>;
  readonly #fetch: typeof fetch;
  readonly #assertLease: () => Promise<void>;

  constructor(
    config: z.output<typeof ConfigSchema>,
    fetchImpl: typeof fetch,
    assertLease: () => Promise<void>,
  ) {
    this.#config = config;
    this.#fetch = fetchPort(fetchImpl);
    this.#assertLease = assertLease;
  }

  async capture() {
    const [keep, authorizations] = await Promise.all([
      this.retainedLogins(),
      this.#list("credential-authorizations", AuthorizationSchema),
    ]);
    if (
      new Set(authorizations.map((item) => item["credential_id"])).size !==
      authorizations.length
    )
      throw new Error("github_credential_cleanup_duplicate_authorization");
    return {
      keep,
      orphans: authorizations
        .filter(({ login }) => !keep.includes(login))
        .map((item) => ({
          credentialId: item["credential_id"],
          login: item.login,
        }))
        .toSorted((left, right) => left.credentialId - right.credentialId),
    };
  }

  async retainedLogins(): Promise<string[]> {
    const org = OrganizationSchema.parse(await this.#json(""));
    if (
      String(org.id) !== this.#config.organizationId ||
      org.login !== this.#config.organizationLogin
    )
      throw new Error("github_credential_cleanup_organization_pin_mismatch");
    const [members, collaborators] = await Promise.all([
      this.#list("members", ActorSchema),
      this.#list("outside_collaborators", ActorSchema),
    ]);
    return [
      ...new Set([...members, ...collaborators].map(({ login }) => login)),
    ].toSorted();
  }

  async fingerprints(keep: string[]) {
    return [
      {
        authority: "github",
        resourceId: this.#config.organizationId,
        resourceType: "organization-participants",
        version: await sha256Hex(keep),
      },
    ];
  }

  async readTarget(target: Target): Promise<Target | null> {
    const authorizations = await this.#list(
      `credential-authorizations?login=${encodeURIComponent(target.login)}`,
      AuthorizationSchema,
    );
    const existing = authorizations.find(
      (item) => item["credential_id"] === target.credentialId,
    );
    if (existing === undefined) return null;
    if (existing.login !== target.login)
      throw new Error("github_credential_cleanup_authorization_owner_mismatch");
    return target;
  }

  async revoke(target: Target): Promise<void> {
    const keep = await this.retainedLogins();
    if (keep.includes(target.login))
      throw new Error("github_credential_cleanup_participant_retained");
    if ((await this.readTarget(target)) === null) return;
    await this.#assertLease();
    const outcome = await providerWrite(async () => {
      const response = await this.#request(
        `credential-authorizations/${String(target.credentialId)}`,
        "DELETE",
      );
      await response.body?.cancel();
      if (response.status !== 204 && response.status !== 404)
        throw new Error(
          `github_credential_cleanup_delete_http_${String(response.status)}`,
        );
    });
    if ((await this.readTarget(target)) === null) return;
    if (outcome.kind === "uncertain") throw outcome.error;
    throw new Error("github_credential_cleanup_readback_mismatch");
  }

  async #list<T>(path: string, schema: z.ZodType<T>): Promise<T[]> {
    const items: T[] = [];
    for (let page = 1; page <= MAX_PAGES; page++) {
      // eslint-disable-next-line no-await-in-loop -- Complete, bounded pagination precedes any deletion.
      const response = await this.#request(
        `${path}${path.includes("?") ? "&" : "?"}per_page=${String(PAGE_SIZE)}&page=${String(page)}`,
      );
      if (!response.ok) {
        // eslint-disable-next-line no-await-in-loop -- Dispose each failed page before refusing the incomplete inventory.
        await response.body?.cancel();
        throw new Error(
          `github_credential_cleanup_inventory_http_${String(response.status)}`,
        );
      }
      // eslint-disable-next-line no-await-in-loop -- Parsing is part of each serialized page read.
      const rows = z.array(schema).parse(await response.json());
      items.push(...rows);
      if (rows.length < PAGE_SIZE) return items;
    }
    throw new Error("github_credential_cleanup_inventory_page_limit");
  }

  async #json(path: string): Promise<unknown> {
    const response = await this.#request(path);
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(
        `github_credential_cleanup_inventory_http_${String(response.status)}`,
      );
    }
    return response.json();
  }

  async #request(path: string, method = "GET"): Promise<Response> {
    const base = `https://api.github.com/orgs/${encodeURIComponent(this.#config.organizationLogin)}`;
    return this.#fetch(`${base}${path === "" ? "" : `/${path}`}`, {
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${this.#config.token}`,
        "user-agent": "workspace-sync",
        "x-github-api-version": "2022-11-28",
      },
      method,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  }
}
