import { describe, expect, it } from "vitest";

import {
  type BudgetGuardName,
  selectedSlackBranch,
  UnsentInvitationDatabase,
  type UnsentInvitationSnapshot,
  unsentInvitationSnapshot,
} from "./support/unsent-slack-invitation-fixture.ts";

const GUARDS = [
  "identity_reconciliation_budget_no_delete",
  "identity_reconciliation_budget_no_replace",
  "identity_reconciliation_budget_no_update",
] as const satisfies readonly BudgetGuardName[];

function database(): UnsentInvitationDatabase {
  return new UnsentInvitationDatabase(unsentInvitationSnapshot());
}

function publicInvitations(): UnsentInvitationSnapshot {
  const value = unsentInvitationSnapshot();
  selectedSlackBranch(value).selectedChannelAdditions = [
    { channelId: "CONE", isPrivate: false },
  ];
  return value;
}

describe("unsent scheduled Slack invitations", () => {
  it("clears a finished refusal that never reserved a Slack write", () => {
    const db = database();
    expect(db.matches()).toBe(true);
    db.reserve("google-workspace");
    db.reserve("slack", 1001);
    expect(db.matches()).toBe(true);
  });

  it("accepts the same guards stored across several lines", () => {
    const multiline = (sql: string) =>
      sql
        .replace(" BEFORE ", "\nBEFORE ")
        .replace(" WHEN ", "\nWHEN ")
        .replace(" WHERE ", "\n  WHERE ")
        .replace(" BEGIN SELECT", "\nBEGIN\n  SELECT")
        .replace("; END", ";\nEND");
    const db = new UnsentInvitationDatabase(
      unsentInvitationSnapshot(),
      multiline,
    );
    expect(db.matches()).toBe(true);
    db.reserve("slack");
    expect(db.matches()).toBe(false);
  });

  it("stays blocked once Slack may have been called", () => {
    const db = database();
    db.reserve("slack");
    expect(db.matches()).toBe(false);
  });

  it.each(GUARDS)("stays blocked when %s is missing", (name) => {
    const db = database();
    db.dropGuard(name);
    expect(db.matches()).toBe(false);
  });

  it("clears a finished run that only invited people to public channels", () => {
    const value = publicInvitations();
    const db = new UnsentInvitationDatabase(value);
    db.reserve("slack");
    expect(db.matches()).toBe(true);
  });

  it.each([true, undefined])(
    "stays blocked when one sent invitation has isPrivate %s",
    (isPrivate) => {
      const value = publicInvitations();
      selectedSlackBranch(value).selectedChannelAdditions?.push({
        channelId: "CTWO",
        ...(isPrivate !== undefined && { isPrivate }),
      });
      const db = new UnsentInvitationDatabase(value);
      db.reserve("slack");
      expect(db.matches()).toBe(false);
    },
  );

  it.each<[string, (value: UnsentInvitationSnapshot) => void]>([
    ["a running tick", (value) => void (value.phase = "launched")],
    ["an unread receipt", (value) => void (value.receipt.verifiedAtMs = 1)],
    [
      "a receipt for another tick",
      (value) => void (value.receipt.tickId = "d".repeat(64)),
    ],
    [
      "another unresolved branch",
      (value) => {
        value.branchAttempts.push({
          branchId: "github-access",
          state: "attempted",
        });
      },
    ],
    [
      "a user-group write",
      (value) =>
        void selectedSlackBranch(value).selectedUserGroups?.push({
          handle: "x",
        }),
    ],
    [
      "a channel rename",
      (value) =>
        void (selectedSlackBranch(value).selectedChannelRename = {
          channelId: "CONE",
        }),
    ],
    [
      "a channel removal",
      (value) =>
        void selectedSlackBranch(value).selectedProvenanceChannelRemovals?.push(
          {
            channelId: "CONE",
          },
        ),
    ],
    [
      "no invitation at all",
      (value) =>
        void selectedSlackBranch(value).selectedChannelAdditions?.splice(0),
    ],
  ])("stays blocked for %s", (_name, mutate) => {
    for (const value of [unsentInvitationSnapshot(), publicInvitations()]) {
      mutate(value);
      expect(new UnsentInvitationDatabase(value).matches()).toBe(false);
    }
  });
});
