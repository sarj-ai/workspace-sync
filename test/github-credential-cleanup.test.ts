import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { runScheduledGitHubCredentialCleanup } from "../src/execution/run-scheduled-git-hub-credential-cleanup.ts";
import {
  activeResourceLease,
  resourceLeaseKey,
  type ResourceLeaseRepository,
} from "../src/identity-sync/resource-lease.ts";

const CONFIG = {
  enabled: true,
  organizationId: "123",
  organizationLogin: "example",
  signingKey: "a".repeat(48),
  token: "synthetic-token",
};
interface Authorization {
  "credential_id": number;
  login: string;
}

function leaseRepository() {
  const lease = activeResourceLease({
    expiresAtMs: Date.now() + 900_000,
    generation: 1,
    ownerId: "f79897ad-e687-4c90-a74a-e97981fef7b7",
    resourceKey: resourceLeaseKey("identity-sync/github-credentials:123"),
  });
  return {
    acquire: vi.fn<ResourceLeaseRepository["acquire"]>(async () => ({
      kind: "acquired",
      lease,
    })),
    assertActive: vi.fn<ResourceLeaseRepository["assertActive"]>(
      async () => undefined,
    ),
    release: vi.fn<ResourceLeaseRepository["release"]>(async () => undefined),
  };
}

class GitHubFixture {
  authorizations: Authorization[] = [];
  members: string[] = [];
  collaborators: string[] = [];
  organizationId = 123;
  memberReads = 0;
  beforeRead: (url: URL) => void = () => undefined;
  deletion:
    | "success"
    | "lost-response"
    | "rejected"
    | "false-ack"
    | "already-removed" = "success";
  inventoryFailure: { path: string; page: string; status: number } | undefined;
  malformed = false;

  fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
    const url = new URL(requestUrl(input));
    expect(url.origin).toBe("https://api.github.com");
    expect(init?.redirect).toBe("manual");
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    if (init?.method === "DELETE") {
      const id = Number(url.pathname.split("/").at(-1));
      if (this.deletion === "rejected")
        return new Response(null, { status: 403 });
      if (this.deletion !== "false-ack")
        this.authorizations = this.authorizations.filter(
          (row) => row["credential_id"] !== id,
        );
      if (this.deletion === "lost-response")
        throw new Error("synthetic transport interruption");
      return new Response(null, {
        status: this.deletion === "already-removed" ? 404 : 204,
      });
    }
    if (url.pathname.endsWith("/members")) this.memberReads++;
    this.beforeRead(url);
    if (url.pathname === "/orgs/example")
      return Response.json({ id: this.organizationId, login: "example" });
    const page = url.searchParams.get("page") ?? "1";
    const failure = this.inventoryFailure;
    if (
      failure !== undefined &&
      failure.path === url.pathname.split("/").at(-1) &&
      failure.page === page
    )
      return new Response(null, { status: failure.status });
    if (this.malformed) return Response.json({ incomplete: true });
    let rows: unknown[];
    if (url.pathname.endsWith("/members"))
      rows = this.members.map((login) => ({ login }));
    else if (url.pathname.endsWith("/outside_collaborators"))
      rows = this.collaborators.map((login) => ({ login }));
    else if (url.pathname.endsWith("/credential-authorizations")) {
      const login = url.searchParams.get("login");
      rows = this.authorizations.filter(
        (row) => login === null || row.login.toLowerCase() === login,
      );
    } else throw new Error(`Unexpected synthetic URL ${url.pathname}`);
    const start = (Number(page) - 1) * 100;
    return Response.json(rows.slice(start, start + 100));
  });

  deletedIds(): number[] {
    return this.fetchImpl.mock.calls
      .filter(([, init]) => init?.method === "DELETE")
      .map(([input]) => Number(requestUrl(input).split("/").at(-1)));
  }
}

function requestUrl(input: RequestInfo | URL): string {
  if (input instanceof Request) return input.url;
  return input instanceof URL ? input.href : z.string().parse(input);
}

async function run(fixture: GitHubFixture, leases = leaseRepository()) {
  return runScheduledGitHubCredentialCleanup(CONFIG, {
    fetchImpl: fixture.fetchImpl,
    leases,
  });
}

describe("scheduled GitHub SSO credential cleanup", () => {
  it("revokes every orphan credential type and preserves members and outside collaborators", async () => {
    const fixture = new GitHubFixture();
    fixture.members = ["Member"];
    fixture.collaborators = ["Collaborator"];
    fixture.authorizations = [
      { "credential_id": 1, login: "member" },
      { "credential_id": 2, login: "collaborator" },
      ...Array.from({ length: 7 }, (_, index) => ({
        "credential_id": index + 3,
        login: index < 5 ? "former-one" : `former-${String(index)}`,
        "credential_type": [
          "OAuth app token",
          "SSH key",
          "personal access token",
        ][index % 3],
        "token_last_eight": "discarded",
      })),
    ];
    const leases = leaseRepository();
    const result = await run(fixture, leases);
    expect(result).toMatchObject({
      kind: "completed",
      revoked: 7,
      remaining: 0,
    });
    expect(fixture.deletedIds()).toEqual([3, 4, 5, 6, 7, 8, 9]);
    expect(fixture.authorizations).toHaveLength(2);
    expect(leases.assertActive).toHaveBeenCalledTimes(7);
    expect(leases.release).toHaveBeenCalledOnce();
    expect(JSON.stringify(result)).not.toMatch(
      /synthetic-token|discarded|former-one/u,
    );
    await expect(run(fixture)).resolves.toMatchObject({
      revoked: 0,
      remaining: 0,
    });
    expect(fixture.deletedIds()).toHaveLength(7);
  });

  it("reads every page of each access surface before selecting orphan authorizations", async () => {
    const fixture = new GitHubFixture();
    fixture.members = Array.from(
      { length: 101 },
      (_, index) => `member-${String(index)}`,
    );
    fixture.collaborators = Array.from(
      { length: 101 },
      (_, index) => `guest-${String(index)}`,
    );
    fixture.authorizations = fixture.members.map((login, index) => ({
      "credential_id": index + 1,
      login,
    }));
    fixture.authorizations.push(
      { "credential_id": 102, login: "guest-100" },
      { "credential_id": 103, login: "former" },
    );
    await expect(run(fixture)).resolves.toMatchObject({
      revoked: 1,
      remaining: 0,
    });
    expect(fixture.deletedIds()).toEqual([103]);
    for (const surface of [
      "members",
      "outside_collaborators",
      "credential-authorizations",
    ])
      expect(
        fixture.fetchImpl.mock.calls.some(([input]) =>
          requestUrl(input).includes(`${surface}?per_page=100&page=2`),
        ),
      ).toBe(true);
  });

  it.each(["members", "outside_collaborators", "credential-authorizations"])(
    "sends no DELETE after an incomplete %s inventory",
    async (path) => {
      const fixture = new GitHubFixture();
      fixture.authorizations = [{ "credential_id": 1, login: "former" }];
      fixture.inventoryFailure = { path, page: "1", status: 403 };
      await expect(run(fixture)).rejects.toThrow();
      expect(fixture.deletedIds()).toEqual([]);
    },
  );

  it("sends no DELETE if a later page fails", async () => {
    const fixture = new GitHubFixture();
    fixture.members = Array.from(
      { length: 100 },
      (_, index) => `person-${String(index)}`,
    );
    fixture.authorizations = [{ "credential_id": 1, login: "former" }];
    fixture.inventoryFailure = { path: "members", page: "2", status: 500 };
    await expect(run(fixture)).rejects.toThrow();
    expect(fixture.deletedIds()).toEqual([]);
  });

  it.each(["wrong-organization", "invalid-inventory", "duplicate-id"])(
    "sends no DELETE for %s",
    async (scenario) => {
      const fixture = new GitHubFixture();
      fixture.authorizations = [{ "credential_id": 1, login: "former" }];
      if (scenario === "wrong-organization") fixture.organizationId = 999;
      if (scenario === "invalid-inventory") fixture.malformed = true;
      if (scenario === "duplicate-id")
        fixture.authorizations.push({ "credential_id": 1, login: "other" });
      await expect(run(fixture)).rejects.toThrow();
      expect(fixture.deletedIds()).toEqual([]);
    },
  );

  it.each(["members", "collaborators"] as const)(
    "protects a person added to %s immediately before deletion",
    async (surface) => {
      const fixture = new GitHubFixture();
      fixture.authorizations = [{ "credential_id": 1, login: "returning" }];
      fixture.beforeRead = () => {
        if (fixture.memberReads >= 3) fixture[surface] = ["returning"];
      };
      await expect(run(fixture)).rejects.toThrow();
      expect(fixture.deletedIds()).toEqual([]);
    },
  );

  it("does not write after losing its lease", async () => {
    const fixture = new GitHubFixture();
    fixture.authorizations = [{ "credential_id": 1, login: "former" }];
    const leases = leaseRepository();
    leases.assertActive.mockRejectedValue(new Error("fenced"));
    await expect(run(fixture, leases)).rejects.toThrow();
    expect(fixture.deletedIds()).toEqual([]);
  });

  it.each(["success", "lost-response", "already-removed"] as const)(
    "requires authoritative absence after %s",
    async (deletion) => {
      const fixture = new GitHubFixture();
      fixture.deletion = deletion;
      fixture.authorizations = [{ "credential_id": 1, login: "former" }];
      await expect(run(fixture)).resolves.toMatchObject({
        revoked: 1,
        remaining: 0,
      });
    },
  );

  it.each(["rejected", "false-ack"] as const)(
    "reports failure and stops the batch after %s",
    async (deletion) => {
      const fixture = new GitHubFixture();
      fixture.deletion = deletion;
      fixture.authorizations = [
        { "credential_id": 1, login: "former-one" },
        { "credential_id": 2, login: "former-two" },
      ];
      await expect(run(fixture)).rejects.toThrow();
      expect(fixture.deletedIds()).toEqual([1]);
      expect(fixture.authorizations).toHaveLength(2);
    },
  );

  it("continues a bounded backlog on subsequent scheduled ticks", async () => {
    const fixture = new GitHubFixture();
    fixture.authorizations = Array.from({ length: 101 }, (_, index) => ({
      "credential_id": index + 1,
      login: "former",
    }));
    await expect(run(fixture)).resolves.toMatchObject({
      revoked: 100,
      remaining: 1,
    });
    await expect(run(fixture)).resolves.toMatchObject({
      revoked: 1,
      remaining: 0,
    });
    expect(fixture.deletedIds()).toHaveLength(101);
  });

  it.each(["disabled", "busy"] as const)(
    "does not read or write when %s",
    async (kind) => {
      const fixture = new GitHubFixture();
      const leases = leaseRepository();
      if (kind === "busy") leases.acquire.mockResolvedValue({ kind: "busy" });
      await expect(
        runScheduledGitHubCredentialCleanup(
          { ...CONFIG, enabled: kind !== "disabled" },
          { fetchImpl: fixture.fetchImpl, leases },
        ),
      ).resolves.toEqual({ kind });
      expect(fixture.fetchImpl).not.toHaveBeenCalled();
      expect(leases.release).not.toHaveBeenCalled();
    },
  );
});
