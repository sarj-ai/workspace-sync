export const IDENTITY_BUDGET_TRIGGER_DEFINITIONS = Object.freeze({
  "identity_reconciliation_budget_no_update":
    "CREATE TRIGGER identity_reconciliation_budget_no_update BEFORE UPDATE ON identity_reconciliation_budget_reservation BEGIN SELECT RAISE(ABORT, 'identity_budget_reservation_immutable'); END",
  "identity_reconciliation_budget_no_delete":
    "CREATE TRIGGER identity_reconciliation_budget_no_delete BEFORE DELETE ON identity_reconciliation_budget_reservation BEGIN SELECT RAISE(ABORT, 'identity_budget_reservation_permanent'); END",
  "identity_reconciliation_budget_no_replace":
    "CREATE TRIGGER identity_reconciliation_budget_no_replace BEFORE INSERT ON identity_reconciliation_budget_reservation WHEN EXISTS (SELECT 1 FROM identity_reconciliation_budget_reservation WHERE parent_execution_key = NEW.parent_execution_key AND service_id = NEW.service_id AND (google_user_id IS NOT NEW.google_user_id OR reserved_at_ms IS NOT NEW.reserved_at_ms)) BEGIN SELECT RAISE(ABORT, 'identity_budget_reservation_immutable'); END",
});
