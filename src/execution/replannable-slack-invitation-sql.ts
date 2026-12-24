import { IDENTITY_BUDGET_TRIGGER_DEFINITIONS } from "./identity-budget-trigger-definitions.ts";

const SLACK_BRANCH = "$.execution.params.plan.branches[2]";
const NORMALIZED_TRIGGER_SQL =
  "replace(replace(replace(sql, char(10), ' '), '  ', ' '), '  ', ' ')";
const BUDGET_GUARDS_INTACT_SQL = Object.entries(
  IDENTITY_BUDGET_TRIGGER_DEFINITIONS,
)
  .map(
    ([name, sql]) =>
      `EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = '${name}' AND ${NORMALIZED_TRIGGER_SQL} = '${sql.replaceAll("'", "''")}')`,
  )
  .join("\n  AND ");

const ONLY_PUBLIC_INVITATIONS_SQL = `NOT EXISTS (
    SELECT 1 FROM json_each(snapshot_json, '${SLACK_BRANCH}.selectedChannelAdditions') AS addition
    WHERE json_type(addition.value, '$.isPrivate') IS NOT 'false')`;

export const REPLANNABLE_SLACK_INVITATION_SQL = `COALESCE((
  EXISTS (SELECT 1 FROM json_each(snapshot_json, '$.branchAttempts') AS unsent
    WHERE json_extract(unsent.value, '$.branchId') = 'slack-groups-channels'
      AND json_extract(unsent.value, '$.state') = 'attempted')
  AND NOT EXISTS (SELECT 1 FROM json_each(snapshot_json, '$.branchAttempts') AS other
    WHERE json_extract(other.value, '$.branchId') IS NOT 'slack-groups-channels'
      AND json_extract(other.value, '$.state') IS NOT 'verified')
  AND json_extract(snapshot_json, '$.phase') = 'terminal'
  AND json_extract(snapshot_json, '$.outcome') = 'failed'
  AND json_extract(snapshot_json, '$.scheduledAtMs') = scheduled_at_ms
  AND json_type(snapshot_json, '$.execution.result') = 'null'
  AND json_extract(snapshot_json, '$.receipt.outcome') = 'failed'
  AND json_extract(snapshot_json, '$.receipt.tickId') = tick_id
  AND json_extract(snapshot_json, '$.receipt.workflowId') = json_extract(snapshot_json, '$.workflowId')
  AND json_extract(snapshot_json, '$.receipt.planHash') = json_extract(snapshot_json, '$.planHash')
  AND json_extract(snapshot_json, '$.receipt.verifiedAtMs') >= json_extract(snapshot_json, '$.completedAtMs')
  AND json_extract(snapshot_json, '${SLACK_BRANCH}.branchId') = 'slack-groups-channels'
  AND json_extract(snapshot_json, '${SLACK_BRANCH}.execution') = 'managed'
  AND json_array_length(snapshot_json, '${SLACK_BRANCH}.selectedChannelAdditions') > 0
  AND json_type(snapshot_json, '${SLACK_BRANCH}.selectedChannelRename') = 'null'
  AND json_array_length(snapshot_json, '${SLACK_BRANCH}.selectedUserGroups') = 0
  AND json_array_length(snapshot_json, '${SLACK_BRANCH}.selectedProvenanceChannelRemovals') = 0
  AND (${ONLY_PUBLIC_INVITATIONS_SQL}
    OR (NOT EXISTS (SELECT 1 FROM identity_reconciliation_budget_reservation AS reservation
      WHERE reservation.service_id = 'slack'
        AND reservation.parent_execution_key = 'identity-budget:v1:scheduled:organization-sync:' || scheduled_at_ms)
    AND ${BUDGET_GUARDS_INTACT_SQL}))
), 0)`;
