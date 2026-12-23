import { describe, expect, it } from "vitest";

import type { WorkspaceDirectoryPlan } from "../src/execution/contracts.ts";
import { slackSelectedChannelAdditionsConverged } from "../src/execution/runtime.ts";
import {
  isScheduledSlackAccessReconciliation,
  isScheduledSlackPublicChannelInvitation,
  MAX_SCHEDULED_SLACK_CHANNEL_INVITATIONS,
  MAX_SCHEDULED_SLACK_CHANNEL_INVITEES,
} from "../src/execution/scheduled-slack-membership-addition.ts";

type SlackAccessPlan = WorkspaceDirectoryPlan["branches"][2];
type Addition = SlackAccessPlan["additions"][number];

function invite(
  channelId: string,
  overrides: Partial<Addition> = {},
): Addition {
  return {
    channelId,
    channelName: `asks-${channelId.toLowerCase()}`,
    identity: "employee@example.com",
    isPrivate: false,
    slackUserId: "UEMPLOYEE",
    ...overrides,
  };
}

function branch(
  selected: readonly Addition[],
  overrides: Record<string, unknown> = {},
  pending: readonly Addition[] = selected,
): SlackAccessPlan {
  return {
    additions: [...pending],
    branchId: "slack-groups-channels",
    channelRenames: [],
    diagnostics: [],
    execution: "managed",
    killSwitchEngaged: false,
    lifecycle: {
      googleTeamGroupsOutsideAssignmentAllowlist: [],
      nonstandardPublicChannels: [],
      privateChannelRenameCandidates: [],
      slackTeamChannelCollisions: [],
      slackUsersWithoutTeamAssignment: [],
      verticalRetirementCandidates: [],
    },
    planHash: "a".repeat(64),
    removals: [],
    selectedChannelAdditions: [...selected],
    selectedChannelRename: null,
    selectedProvenanceChannelRemovals: [],
    selectedRemovalCount: 0,
    selectedUserGroupHandles: [],
    selectedUserGroups: [],
    userGroups: [],
    ...overrides,
  } as unknown as SlackAccessPlan;
}

describe("scheduled public channel invitations", () => {
  it("applies one identity's bounded public-channel invitations without review", () => {
    const plan = branch([invite("CONE"), invite("CTWO")]);
    expect(isScheduledSlackPublicChannelInvitation(plan)).toBe(true);
    expect(isScheduledSlackAccessReconciliation(plan)).toBe(true);
  });

  it("applies up to fifty people joining one public channel without review", () => {
    const people = (count: number, overrides: Partial<Addition> = {}) =>
      Array.from({ length: count }, (_, index) =>
        invite("CONE", {
          identity: `employee-${String(index)}@example.com`,
          slackUserId: `UEMPLOYEE${String(index)}`,
          ...overrides,
        }),
      );
    const full = people(MAX_SCHEDULED_SLACK_CHANNEL_INVITEES);
    expect(MAX_SCHEDULED_SLACK_CHANNEL_INVITEES).toBe(50);
    expect(isScheduledSlackAccessReconciliation(branch(full))).toBe(true);
    for (const rejected of [
      people(MAX_SCHEDULED_SLACK_CHANNEL_INVITEES + 1),
      people(2, { isPrivate: true }),
      people(2, { identity: "employee@example.com" }),
      [...people(2), ...people(1)],
    ])
      expect(isScheduledSlackAccessReconciliation(branch(rejected))).toBe(
        false,
      );
  });

  it("treats a batch as applied only when nobody invited is still pending", () => {
    const planned = {
      selectedChannelAdditions: [
        invite("CONE"),
        invite("CONE", { slackUserId: "UOTHER" }),
      ],
    };
    expect(
      slackSelectedChannelAdditionsConverged(planned, {
        additions: [invite("CONE", { slackUserId: "UOTHER" })],
      }),
    ).toBe(false);
    expect(
      slackSelectedChannelAdditionsConverged(planned, {
        additions: [invite("CTWO")],
      }),
    ).toBe(true);
  });

  it("keeps private-channel invitations behind operator review", () => {
    const plan = branch([
      invite("CONE"),
      invite("CPRIVATE", { isPrivate: true }),
    ]);
    expect(isScheduledSlackAccessReconciliation(plan)).toBe(false);
  });

  it("rejects a selection that does not match a pending public addition", () => {
    expect(
      isScheduledSlackPublicChannelInvitation(branch([invite("CONE")], {}, [])),
    ).toBe(false);
    expect(
      isScheduledSlackPublicChannelInvitation(
        branch([invite("CONE")], {}, [invite("CONE", { isPrivate: true })]),
      ),
    ).toBe(false);
  });

  it("rejects batches spanning identities, repeating a channel or exceeding the bound", () => {
    expect(
      isScheduledSlackPublicChannelInvitation(
        branch([invite("CONE"), invite("CTWO", { slackUserId: "UOTHER" })]),
      ),
    ).toBe(false);
    expect(
      isScheduledSlackPublicChannelInvitation(
        branch([invite("CONE"), invite("CONE")]),
      ),
    ).toBe(false);
    const tooMany = Array.from(
      { length: MAX_SCHEDULED_SLACK_CHANNEL_INVITATIONS + 1 },
      (_, index) => invite(`C${String(index)}`),
    );
    expect(isScheduledSlackPublicChannelInvitation(branch(tooMany))).toBe(
      false,
    );
  });

  it("rejects invitations combined with any other Slack access work", () => {
    const additions = [invite("CONE")];
    for (const overrides of [
      { selectedRemovalCount: 1 },
      { selectedChannelRename: { channelId: "CONE" } },
      { selectedProvenanceChannelRemovals: [{ channelId: "CONE" }] },
      { selectedUserGroups: [{ handle: "group-all" }] },
      { execution: "audit-only" },
    ]) {
      expect(
        isScheduledSlackPublicChannelInvitation(branch(additions, overrides)),
      ).toBe(false);
    }
    expect(isScheduledSlackPublicChannelInvitation(branch([]))).toBe(false);
  });
});
