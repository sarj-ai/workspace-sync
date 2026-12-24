export const SUPERSEDED_BY_EXPIRED_DELETION_SQL = `WITH expired_deletion AS MATERIALIZED (
  SELECT tombstone.deleted_at_ms
  FROM identity_lifecycle_event AS claimed
  JOIN identity_tombstone AS tombstone USING (google_user_id)
  WHERE claimed.event_key = ?1 AND claimed.google_user_id = ?2
    AND claimed.state = 'claimed' AND claimed.claim_owner_id = ?3
    AND claimed.claim_generation = ?4 AND claimed.claim_expires_at_ms > ?5
    AND claimed.authority_state != 'deleted'
    AND claimed.occurred_at_ms < tombstone.deleted_at_ms
    AND tombstone.deleted_at_ms < ?5 - ?6 AND tombstone.retained_until_ms > ?5
    AND NOT EXISTS (
      SELECT 1 FROM identity_lifecycle_event AS newer
      WHERE newer.google_user_id = claimed.google_user_id
        AND newer.authority_state != 'deleted'
        AND newer.occurred_at_ms >= tombstone.deleted_at_ms
    )
)
UPDATE identity_lifecycle_event AS target
SET state = 'terminal_failed', error_code = 'deleted_authority_expired_review_required',
  next_attempt_at_ms = NULL, claim_owner_id = NULL, claim_expires_at_ms = NULL
WHERE target.google_user_id = ?2 AND target.authority_state != 'deleted'
  AND target.completed_at_ms IS NULL
  AND (target.state = 'pending' OR (target.state = 'claimed'
    AND target.event_key = ?1 AND target.claim_owner_id = ?3
    AND target.claim_generation = ?4))
  AND EXISTS (SELECT 1 FROM expired_deletion
    WHERE target.occurred_at_ms < expired_deletion.deleted_at_ms)`;
