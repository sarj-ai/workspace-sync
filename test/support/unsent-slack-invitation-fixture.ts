import { DatabaseSync } from "node:sqlite";

import { IDENTITY_BUDGET_TRIGGER_DEFINITIONS } from "../../src/execution/identity-budget-trigger-definitions.ts";
import { REPLANNABLE_SLACK_INVITATION_SQL } from "../../src/execution/replannable-slack-invitation-sql.ts";

const TICK = "a".repeat(64);
const SCHEDULED_AT = 1000;

export function unsentInvitationSnapshot() {
  return {
    tickId: TICK,
    scheduledAtMs: SCHEDULED_AT,
    completedAtMs: 2000,
    phase: "terminal",
    outcome: "failed",
    planHash: "b".repeat(64),
    workflowId: "c".repeat(64),
    receipt: {
      outcome: "failed",
      tickId: TICK,
      planHash: "b".repeat(64),
      workflowId: "c".repeat(64),
      verifiedAtMs: 2001,
    },
    branchAttempts: [
      { branchId: "google-group-cleanup", state: "verified" },
      { branchId: "slack-groups-channels", state: "attempted" },
    ],
    execution: {
      result: null,
      params: {
        plan: {
          branches: [
            { branchId: "slack-profiles" },
            { branchId: "drive-org-chart" },
            {
              branchId: "slack-groups-channels",
              execution: "managed",
              selectedChannelAdditions: [
                { channelId: "CONE", isPrivate: true },
              ] as { channelId: string; isPrivate?: boolean }[],
              selectedChannelRename: null as null | { channelId: string },
              selectedUserGroups: [] as { handle: string }[],
              selectedProvenanceChannelRemovals: [] as { channelId: string }[],
            },
          ],
        },
      },
    },
  };
}
export type UnsentInvitationSnapshot = ReturnType<
  typeof unsentInvitationSnapshot
>;

const MATCH_SQL = [
  "SELECT",
  REPLANNABLE_SLACK_INVITATION_SQL,
  "AS matched FROM workspace_directory_schedule_tick",
].join(" ");
const DROP_GUARD_SQL = {
  "identity_reconciliation_budget_no_delete":
    "DROP TRIGGER identity_reconciliation_budget_no_delete",
  "identity_reconciliation_budget_no_replace":
    "DROP TRIGGER identity_reconciliation_budget_no_replace",
  "identity_reconciliation_budget_no_update":
    "DROP TRIGGER identity_reconciliation_budget_no_update",
} as const;
export type BudgetGuardName = keyof typeof DROP_GUARD_SQL;

export class UnsentInvitationDatabase {
  readonly #db = new DatabaseSync(":memory:");

  constructor(
    value: UnsentInvitationSnapshot,
    formatTrigger?: (sql: string) => string,
  ) {
    this.#db.exec(`-- dialect: sqlite
      CREATE TABLE workspace_directory_schedule_tick (
        tick_id TEXT, scheduled_at_ms INTEGER, snapshot_json TEXT
      );
      CREATE TABLE identity_reconciliation_budget_reservation (
        parent_execution_key TEXT, service_id TEXT, google_user_id TEXT,
        reserved_at_ms INTEGER
      );`);
    for (const sql of Object.values(IDENTITY_BUDGET_TRIGGER_DEFINITIONS))
      this.#db.exec(formatTrigger === undefined ? sql : formatTrigger(sql));
    this.#db
      .prepare(
        "INSERT INTO workspace_directory_schedule_tick (tick_id, scheduled_at_ms, snapshot_json) VALUES (?, ?, ?)",
      )
      .run(TICK, SCHEDULED_AT, JSON.stringify(value));
  }

  dropGuard(name: BudgetGuardName): void {
    this.#db.exec(DROP_GUARD_SQL[name]);
  }

  reserve(service: string, scheduledAtMs = SCHEDULED_AT): void {
    this.#db
      .prepare(
        "INSERT INTO identity_reconciliation_budget_reservation (parent_execution_key, service_id, google_user_id, reserved_at_ms) VALUES (?, ?, '123', 1500)",
      )
      .run(
        `identity-budget:v1:scheduled:organization-sync:${String(scheduledAtMs)}`,
        service,
      );
  }

  matches(): boolean {
    return this.#db.prepare(MATCH_SQL).get()?.matched === 1;
  }
}

export function selectedSlackBranch(value: UnsentInvitationSnapshot) {
  const branch = value.execution.params.plan.branches[2];
  if (branch === undefined || !("selectedUserGroups" in branch))
    throw new Error("Fixture Slack branch missing");
  return branch;
}
