import {
  type AuthorityIdentity,
  GitHubLoginSchema,
  GitHubUserIdSchema,
} from "../catalog/identity-authority.ts";
import type { GitHubIdentitySeedSnapshot } from "../github-access-audit/git-hub-access-audit-client.ts";

interface Actor {
  readonly id: number;
  readonly login: string;
}

export interface GitHubIdentityInventory {
  readonly invitations: readonly {
    readonly email?: null | string | undefined;
    readonly invitee?: Actor | null | undefined;
    readonly login?: null | string | undefined;
  }[];
  readonly members: readonly Actor[];
  readonly outsideCollaborators: readonly Actor[];
  readonly samlExternalIdentities: GitHubIdentitySeedSnapshot["samlExternalIdentities"];
}

export type UnrecordedGitHubIdentity =
  | {
      readonly githubLogin: ReturnType<typeof GitHubLoginSchema.parse>;
      readonly githubUserId: ReturnType<typeof GitHubUserIdSchema.parse>;
      readonly kind: "account";
    }
  | { readonly detail: string; readonly kind: "unattributed" }
  | { readonly kind: "none" };

export function resolveUnrecordedGitHubIdentity(
  subject: Pick<AuthorityIdentity, "aliases" | "primaryEmail">,
  inventory: GitHubIdentityInventory,
): UnrecordedGitHubIdentity {
  const emails = new Set(
    [subject.primaryEmail, ...(subject.aliases ?? [])].map(normalized),
  );
  const mailboxes = [...emails].map(mailboxNames);
  const companyLogins = new Set(mailboxes.map(({ company }) => company));
  const resembles = (login: string) => {
    const candidate = normalized(login);
    return mailboxes.some(({ mailbox }) =>
      `${candidate}-`.startsWith(`${mailbox}-`),
    );
  };

  const accounts = new Map<string, string>();
  const linkedLogins = new Set<string>();
  for (const {
    databaseId,
    login,
    nameId,
  } of inventory.samlExternalIdentities) {
    if (login !== null && nameId !== null) linkedLogins.add(normalized(login));
    if (nameId === null || !emails.has(normalized(nameId)) || login === null)
      continue;
    if (databaseId === undefined)
      return unattributed("The matching GitHub sign-in has no account ID");
    accounts.set(String(databaseId), normalized(login));
  }
  for (const { id, login } of inventory.outsideCollaborators) {
    if (companyLogins.has(normalized(login)))
      accounts.set(String(id), normalized(login));
  }
  if (accounts.size > 1)
    return unattributed("Several GitHub accounts match this person");
  const [account] = accounts;
  if (account !== undefined) {
    const [id, login] = account;
    return {
      githubLogin: GitHubLoginSchema.parse(login),
      githubUserId: GitHubUserIdSchema.parse(id),
      kind: "account",
    };
  }

  if (inventory.outsideCollaborators.some(({ login }) => resembles(login)))
    return unattributed(
      "A GitHub outside collaborator resembles this person and needs review",
    );
  if (
    inventory.members.some(({ login }) => !linkedLogins.has(normalized(login)))
  )
    return unattributed("A GitHub organization member has no linked sign-in");
  if (
    inventory.invitations.some(({ email, invitee, login }) => {
      const invitedLogin = login ?? invitee?.login;
      if (email == null && invitedLogin == null) return true;
      return (
        (email != null && emails.has(normalized(email))) ||
        (invitedLogin != null && resembles(invitedLogin))
      );
    })
  )
    return unattributed(
      "A pending GitHub invitation may belong to this person",
    );
  return { kind: "none" };
}

function mailboxNames(email: string) {
  const [local = "", domain = ""] = email.split("@");
  const mailbox = local.replaceAll(/[._]/gu, "-");
  return { company: `${mailbox}-${domain.split(".")[0] ?? ""}`, mailbox };
}

function normalized(value: string): string {
  return value.trim().toLowerCase();
}

function unattributed(detail: string): UnrecordedGitHubIdentity {
  return { detail, kind: "unattributed" };
}
