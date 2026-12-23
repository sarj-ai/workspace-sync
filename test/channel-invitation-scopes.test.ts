import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  activeResourceLease,
  resourceLeaseKey,
} from "../src/identity-sync/resource-lease.ts";
import type {
  ManagedTeamPolicy,
  SlackChannelSyncSnapshot,
} from "../src/org-sync/channel-model.ts";
import { OrgChannelSyncService } from "../src/org-sync/channel-service.ts";
import type { IOrgChannelSlackClient } from "../src/org-sync/org-channel-slack-client.ts";
import { channel, fixture } from "./public-channel-enrollment-fixture.ts";

const READ_SCOPES = [
  "channels:read",
  "groups:read",
  "users:read",
  "users:read.email",
  "usergroups:read",
];

function serviceFixture(
  scopes: readonly string[],
  kind: "private" | "public" = "public",
  maxAutomaticChannelInvites = 5,
  googleAdminIds: readonly string[] = [],
) {
  const input = fixture();
  const googleIds = new Map([
    ["one", "123"],
    ["two", "456"],
    ["contractor", "789"],
  ]);
  for (const user of input.activeGoogleUsers)
    user.id = googleIds.get(user.id) ?? user.id;
  for (const group of input.googleGroupInventory)
    for (const member of group.members)
      member.id = googleIds.get(member.id) ?? member.id;
  const state: SlackChannelSyncSnapshot = input.slack;
  state.scopes = [...READ_SCOPES, ...scopes];
  let managedTeams: ManagedTeamPolicy[] = [];
  if (kind === "private") {
    state.channels = [
      { ...channel("CPRIVATE", "employee-team"), isPrivate: true },
      { ...channel("CASKS", "asks-employees"), memberIds: ["UONE", "UTWO"] },
    ];
    state.userGroups.push({
      id: "SEMPLOYEES",
      handle: "group-employees",
      name: "Employees",
      isDisabled: false,
      channelIds: ["CPRIVATE"],
      userIds: ["UONE", "UTWO"],
    });
    managedTeams = [
      {
        accessMode: "direct",
        asksChannel: { name: "asks-employees" },
        asksMembershipMode: "additive",
        channelMode: "required",
        excludedGoogleGroupEmails: input.allTeam.excludedGoogleGroupEmails,
        googleGroupEmail: input.assignmentGroupEmails[0] ?? "",
        legacyPrivateChannel: { name: "legacy-employees" },
        membershipMode: "additive",
        privateChannel: { name: "employee-team" },
        slackUserGroup: {
          handle: "group-employees",
          legacyHandles: [],
          expectedId: "SEMPLOYEES",
        },
      },
    ];
  } else {
    state.channels = [
      ...Array.from({ length: 7 }, (_, index) =>
        channel(`CNEW${String(index)}`, `asks-simulation-${String(index)}`),
      ),
      ...state.channels.filter(({ id }) => id !== "CPUBLIC"),
    ];
  }
  state.inventory = state.channels.map(
    ({ memberIds: _memberIds, ...identity }) => identity,
  );
  const invite = vi.fn<NonNullable<IOrgChannelSlackClient["invite"]>>(
    (channelId, userId) => {
      const selected = state.channels.find(({ id }) => id === channelId);
      if (!selected) throw new Error("Fixture channel missing");
      selected.memberIds.push(userId);
      return Promise.resolve();
    },
  );
  const inviteMembers = vi.fn<
    NonNullable<IOrgChannelSlackClient["inviteMembers"]>
  >(async (channelId, userIds) => {
    const selected = state.channels.find(({ id }) => id === channelId);
    if (!selected) throw new Error("Fixture channel missing");
    selected.memberIds.push(...userIds);
  });
  const listSnapshot = vi.fn<IOrgChannelSlackClient["listSnapshot"]>(() =>
    Promise.resolve(state),
  );
  const getChannelIdentity = vi.fn<
    IOrgChannelSlackClient["getChannelIdentity"]
  >((channelId) => {
    const selected = state.channels.find(({ id }) => id === channelId);
    if (!selected) return Promise.reject(new Error("Fixture channel missing"));
    const { memberIds: _memberIds, ...identity } = selected;
    return Promise.resolve(identity);
  });
  const lease = activeResourceLease({
    expiresAtMs: Date.now() + 60_000,
    generation: 1,
    ownerId: "11111111-1111-4111-8111-111111111111",
    resourceKey: resourceLeaseKey("identity-sync/test-invitation-scopes"),
  });
  const service = new OrgChannelSyncService(
    {
      allTeam: input.allTeam,
      allowedPublicChannelNames: input.allowedPublicChannelNames,
      allowedPublicChannelPrefixes: input.allowedPublicChannelPrefixes,
      assignmentGroupEmails: input.assignmentGroupEmails,
      automaticMemberRemovalScope: { kind: "all_managed" },
      expectedSlackTeamId: "TWORKSPACE",
      managedTeams,
      maxAutomaticAdditions: 10,
      maxAutomaticChannelInvites,
      maxAutomaticRemovals: 0,
      maxAutomaticUserGroupChanges: 0,
      minimumActiveGoogleUsers: 1,
    },
    {
      listAllUsers: async () =>
        input.activeGoogleUsers.map((user) => ({
          ...user,
          aliases: [],
          isAdmin: googleAdminIds.includes(user.id),
          isDelegatedAdmin: false,
          archived: false,
          suspended: false,
        })),
    },
    {
      listAllGroups: () => Promise.resolve(input.managedGroups),
      listGroups: () => Promise.resolve(input.managedGroups),
    },
    {
      listSnapshot,
      invite,
      inviteMembers,
      getChannelIdentity,
      getUserGroup: () => Promise.resolve(state.userGroups[0] ?? null),
      listChannelMembers: (id) =>
        Promise.resolve([
          ...(state.channels.find((c) => c.id === id)?.memberIds ?? []),
        ]),
      kick: () => Promise.reject(new Error("Unexpected removal")),
    },
    {
      acquire: () => Promise.resolve({ kind: "acquired", lease }),
      assertActive: () => Promise.resolve(),
      release: () => Promise.resolve(),
    },
  );
  return {
    service,
    state,
    input,
    invite,
    inviteMembers,
    listSnapshot,
    getChannelIdentity,
  };
}

const RUN = { allowRemovals: false, mode: "live", trigger: "cron" } as const;

beforeEach(() => {
  vi.stubGlobal("fetch", () => {
    throw new Error("Unexpected network request");
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

function singleEmptyChannelFixture(googleAdminIds: readonly string[] = []) {
  const f = serviceFixture(
    ["channels:write.invites"],
    "public",
    50,
    googleAdminIds,
  );
  const target = f.state.channels.find(({ id }) => id === "CNEW0");
  if (target === undefined) throw new Error("Fixture channel missing");
  for (const candidate of f.state.channels)
    if (candidate.id.startsWith("CNEW")) candidate.memberIds = ["UONE", "UTWO"];
  target.memberIds = [];
  const reserve = vi.fn(async (_googleUserId: string) => {});
  const run = async () =>
    f.service.run({ ...RUN, identityBudget: { required: true, reserve } });
  return { ...f, target, reserve, run };
}

describe("public channel invitation batches", () => {
  it("invites everyone pending for one public channel in one call", async () => {
    const f = singleEmptyChannelFixture();
    await expect(f.run()).resolves.toMatchObject({
      status: "success",
      writes: 2,
      errors: [],
    });
    expect(f.inviteMembers).toHaveBeenCalledExactlyOnceWith(
      "CNEW0",
      ["UONE", "UTWO"],
      expect.any(String),
      expect.any(Number),
    );
    expect(f.invite).not.toHaveBeenCalled();
    expect(f.reserve).toHaveBeenCalledExactlyOnceWith("123");
    expect(f.target.memberIds).toEqual(["UONE", "UTWO"]);
  });

  it("defers a Google administrator without failing the run", async () => {
    const f = singleEmptyChannelFixture(["123"]);
    await expect(f.run()).resolves.toMatchObject({
      status: "success",
      writes: 1,
      errors: [],
    });
    expect(f.target.memberIds).toEqual(["UTWO"]);
    const next = await f.service.run({ ...RUN, mode: "audit" });
    expect(next).toMatchObject({ errors: [], selectedChannelAdditions: [] });
    expect(next.additions).toHaveLength(1);
  });

  it("fails when any invited member is missing from the readback", async () => {
    const f = singleEmptyChannelFixture();
    f.inviteMembers.mockImplementationOnce(async (_channelId, userIds) => {
      f.target.memberIds.push(...userIds.slice(0, 1));
    });
    const result = await f.run();
    expect(result).toMatchObject({ status: "failed", writes: 2 });
    expect(result.errors.at(-1)).toContain("readback failed");
  });

  it("sends nothing when the channel becomes private", async () => {
    const f = singleEmptyChannelFixture();
    f.getChannelIdentity.mockResolvedValueOnce({
      id: "CNEW0",
      name: "asks-simulation-0",
      isPrivate: true,
      isArchived: false,
    });
    await expect(f.run()).resolves.toMatchObject({
      status: "failed",
      writes: 0,
    });
    expect(f.inviteMembers).not.toHaveBeenCalled();
    expect(f.reserve).not.toHaveBeenCalled();
  });

  it("sends nothing when one selected person is no longer authorized", async () => {
    const f = singleEmptyChannelFixture();
    f.reserve.mockImplementationOnce(async () => {
      f.target.memberIds.push("UTWO");
    });
    await expect(f.run()).resolves.toMatchObject({
      status: "failed",
      writes: 0,
    });
    expect(f.inviteMembers).not.toHaveBeenCalled();
  });
});

describe("plan hash stability", () => {
  const audit = {
    allowRemovals: false,
    mode: "audit",
    trigger: "http",
  } as const;

  it("ignores manual manager targets and still binds pending access", async () => {
    const f = serviceFixture(["groups:write.invites"], "private");
    const group = f.input.managedGroups.find(
      ({ email }) => email === f.input.assignmentGroupEmails[0],
    );
    const member = group?.members.find(({ email }) => email.startsWith("one@"));
    if (member?.type !== "USER") throw new Error("Fixture member missing");
    member.role = "MANAGER";
    const manager = await f.service.run(audit);
    member.role = "OWNER";
    const owner = await f.service.run(audit);
    expect(manager.managerTargets).not.toEqual(owner.managerTargets);
    expect(owner.planHash).toBe(manager.planHash);
    f.state.channels
      .find(({ id }) => id === "CPRIVATE")
      ?.memberIds.push("UTWO");
    const joined = await f.service.run(audit);
    expect(joined.planHash).not.toBe(owner.planHash);
  });
});

describe("Slack invitation scope compatibility", () => {
  it("defers a privileged identity instead of failing the run", async () => {
    const f = serviceFixture(["channels:write.invites"]);
    for (const target of f.state.channels)
      if (target.id.startsWith("CNEW")) target.memberIds = [];
    const admin = f.state.members.find(({ id }) => id === "UONE");
    if (admin === undefined) throw new Error("Fixture member missing");
    admin["is_admin"] = true;
    let pendingForAdmin = 0;
    for (let run = 0; run < 2; run++) {
      const result = await f.service.run({
        ...RUN,
        identityBudget: {
          required: true,
          reserve: vi.fn(async () => undefined),
        },
      });
      expect(result).toMatchObject({ status: "success", errors: [] });
      pendingForAdmin = result.additions.filter(
        ({ slackUserId }) => slackUserId === "UONE",
      ).length;
    }
    expect(pendingForAdmin).toBe(7);
    const invited = new Set(f.invite.mock.calls.map(([, userId]) => userId));
    expect(invited).toEqual(new Set(["UTWO"]));
    const enrolled = f.state.channels.filter(({ id }) => id.startsWith("CNEW"));
    for (const target of enrolled) expect(target.memberIds).toEqual(["UTWO"]);
  });

  it("drains mixed-user enrollment through bounded single-identity batches", async () => {
    const f = serviceFixture(["channels:write.invites"]);
    for (const target of f.state.channels)
      if (target.id.startsWith("CNEW")) target.memberIds = [];
    for (let run = 0; run < 4; run++) {
      const start = f.invite.mock.calls.length;
      let reservedIdentity: string | undefined;
      const reserve = vi.fn(async (googleUserId: string) => {
        reservedIdentity ??= googleUserId;
        expect(googleUserId).toBe(reservedIdentity);
      });
      const result = await f.service.run({
        ...RUN,
        identityBudget: { required: true, reserve },
      });
      expect(result).toMatchObject({ status: "success", errors: [] });
      expect(result.writes).toBeGreaterThan(0);
      expect(result.writes).toBeLessThanOrEqual(5);
      const writes = f.invite.mock.calls.slice(start);
      const selected = new Set(writes.map(([, userId]) => userId));
      expect(selected.size).toBe(1);
      expect(reserve).toHaveBeenCalled();
      expect(reservedIdentity).toBe(selected.has("UONE") ? "123" : "456");
    }
    expect(f.invite).toHaveBeenCalledTimes(14);
    const enrolledChannels = f.state.channels.filter(({ id }) =>
      id.startsWith("CNEW"),
    );
    for (const target of enrolledChannels)
      expect(target.memberIds.toSorted()).toEqual(["UONE", "UTWO"]);
    expect(
      f.state.channels.find(({ id }) => id === "CPRIVATE")?.memberIds,
    ).toEqual(["UONE"]);
    expect(
      f.state.channels.find(({ id }) => id === "CARCHIVED")?.memberIds,
    ).toEqual(["UONE"]);
  });

  it.each(["channels:write", "channels:write.invites"])(
    "converges public enrollment with %s under the existing safety ceiling",
    async (scope) => {
      const f = serviceFixture([scope]);
      const first = await f.service.run(RUN);
      expect(first).toMatchObject({ status: "success", writes: 5, errors: [] });
      expect(first.warnings).toContain(
        "2 direct channel membership additions deferred by the per-run safety ceiling",
      );
      await expect(f.service.run(RUN)).resolves.toMatchObject({
        status: "success",
        writes: 2,
        errors: [],
      });
      await expect(f.service.run(RUN)).resolves.toMatchObject({
        writes: 0,
        errors: [],
      });
      expect(f.invite).toHaveBeenCalledTimes(7);
      expect(f.invite.mock.calls.every(([, userId]) => userId === "UTWO")).toBe(
        true,
      );
      expect(
        f.state.channels.find(({ id }) => id === "CPRIVATE")?.memberIds,
      ).not.toContain("UTWO");
      expect(
        f.state.channels.find(({ id }) => id === "CARCHIVED")?.memberIds,
      ).not.toContain("UTWO");
      const future = channel("CFUTURE", "asks-new-team");
      f.state.channels.push(future);
      f.state.inventory.push(future);
      await expect(f.service.run(RUN)).resolves.toMatchObject({
        status: "success",
        writes: 1,
        errors: [],
      });
      expect(f.invite).toHaveBeenLastCalledWith(
        "CFUTURE",
        "UTWO",
        expect.any(String),
        expect.any(Number),
      );
      expect(f.listSnapshot.mock.calls.at(-1)?.[5]).toEqual(["asks-"]);
      expect(f.state.userGroups[0]?.channelIds).toEqual([]);
    },
  );

  it("reads full authority once for one person's public channels", async () => {
    const f = serviceFixture(["channels:write.invites"]);
    const reserve = vi.fn(async (_googleUserId: string) => {});
    const result = await f.service.run({
      ...RUN,
      identityBudget: { required: true, reserve },
    });
    expect(result).toMatchObject({ status: "success", writes: 5 });
    expect(f.invite).toHaveBeenCalledTimes(5);
    expect(new Set(f.invite.mock.calls.map(([, userId]) => userId)).size).toBe(
      1,
    );
    expect(f.getChannelIdentity).toHaveBeenCalledTimes(5);
    expect(reserve).toHaveBeenCalledOnce();
    expect(f.listSnapshot).toHaveBeenCalledTimes(4);
  });

  it("still stops unwritten invitations when channel authority changes after a verified write", async () => {
    const f = serviceFixture(["channels:write.invites"]);
    const invite = f.invite.getMockImplementation();
    if (!invite) throw new Error("Fixture invitation implementation missing");
    f.invite.mockImplementationOnce(async (...args) => {
      await invite(...args);
      const next = f.state.channels.find(({ id }) => id === "CNEW1");
      const inventory = f.state.inventory.find(({ id }) => id === "CNEW1");
      if (!next || !inventory) throw new Error("Fixture next channel missing");
      next.isPrivate = true;
      inventory.isPrivate = true;
    });
    const result = await f.service.run({
      ...RUN,
      identityBudget: { required: true, reserve: vi.fn(async () => undefined) },
    });
    expect(result).toMatchObject({ status: "failed", writes: 1 });
    expect(f.invite).toHaveBeenCalledOnce();
    expect(
      f.state.channels.find(({ id }) => id === "CNEW1")?.memberIds,
    ).not.toContain("UTWO");
  });

  it.each(["groups:write", "groups:write.invites", "channels:manage"])(
    "does not admit public invitations using %s",
    async (scope) => {
      const f = serviceFixture([scope]);
      const result = await f.service.run(RUN);
      expect(result).toMatchObject({ status: "blocked", writes: 0 });
      expect(result.errors).toContain(
        "Slack token lacks the matching channel invitation scope",
      );
      expect(f.invite).not.toHaveBeenCalled();
    },
  );

  it.each(["groups:write", "groups:write.invites"])(
    "permits only explicitly managed private invitations with %s",
    async (scope) => {
      const f = serviceFixture([scope], "private");
      await expect(f.service.run(RUN)).resolves.toMatchObject({
        status: "success",
        writes: 1,
        errors: [],
      });
      expect(f.invite).toHaveBeenCalledWith(
        "CPRIVATE",
        "UTWO",
        expect.any(String),
        expect.any(Number),
      );
    },
  );

  it.each(["channels:write", "channels:write.invites"])(
    "does not admit private invitations using %s",
    async (scope) => {
      const f = serviceFixture([scope], "private");
      const result = await f.service.run(RUN);
      expect(result).toMatchObject({ status: "blocked", writes: 0 });
      expect(result.errors).toContain(
        "Slack token lacks the matching channel invitation scope",
      );
      expect(f.invite).not.toHaveBeenCalled();
    },
  );

  it.each(["public", "private"] as const)(
    "blocks %s invitations with read scopes alone",
    async (kind) => {
      const f = serviceFixture([], kind);
      await expect(f.service.run(RUN)).resolves.toMatchObject({
        status: "blocked",
        writes: 0,
      });
      expect(f.invite).not.toHaveBeenCalled();
    },
  );

  it("still rejects a public channel becoming private before its invitation", async () => {
    const f = serviceFixture(["channels:write"]);
    f.getChannelIdentity.mockImplementationOnce(async (channelId) => ({
      id: channelId,
      name: "asks-simulation-0",
      isPrivate: true,
      isArchived: false,
    }));
    const result = await f.service.run(RUN);
    expect(result.writes).toBe(0);
    expect(
      result.errors.some((message) =>
        message.includes("changed before invitation"),
      ),
    ).toBe(true);
    expect(f.invite).not.toHaveBeenCalled();
  });
});
