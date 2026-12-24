import { DatabaseSync } from "node:sqlite";

import { SUPERSEDED_BY_EXPIRED_DELETION_SQL } from "../../src/identity-provisioning/superseded-by-expired-deletion-sql.ts";

const DELETED_AT = 1000;
const WINDOW = 500;
const NOW = 2000;
const HELD_EVENTS_SQL = [
  "SELECT event_key FROM identity_lifecycle_event",
  "WHERE state = 'terminal_failed'",
  "AND error_code = 'deleted_authority_expired_review_required'",
  "ORDER BY event_key",
].join(" ");

export function eventsHeldForReview(
  options: { deletedAt?: number; seenAgain?: boolean; now?: number } = {},
) {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`-- dialect: sqlite
    CREATE TABLE identity_lifecycle_event (
      event_key TEXT PRIMARY KEY, google_user_id TEXT NOT NULL,
      authority_state TEXT NOT NULL, occurred_at_ms INTEGER NOT NULL,
      state TEXT NOT NULL, claim_owner_id TEXT, claim_generation INTEGER DEFAULT 0,
      claim_expires_at_ms INTEGER, completed_at_ms INTEGER, error_code TEXT,
      next_attempt_at_ms INTEGER
    );
    CREATE TABLE identity_tombstone (
      google_user_id TEXT PRIMARY KEY, deleted_at_ms INTEGER, retained_until_ms INTEGER
    );
    INSERT INTO identity_lifecycle_event
      (event_key, google_user_id, authority_state, occurred_at_ms, state,
        claim_owner_id, claim_generation, claim_expires_at_ms) VALUES
      ('claimed', 'gone', 'suspended', 900, 'claimed', 'owner', 1, 9000),
      ('older', 'gone', 'active', 800, 'pending', NULL, 0, NULL),
      ('deletion', 'gone', 'deleted', 1000, 'pending', NULL, 0, NULL),
      ('other-person', 'other', 'suspended', 800, 'pending', NULL, 0, NULL);`);
    db.prepare("INSERT INTO identity_tombstone VALUES ('gone', ?, 9000)").run(
      options.deletedAt ?? DELETED_AT,
    );
    if (options.seenAgain === true)
      db.exec(`INSERT INTO identity_lifecycle_event
          (event_key, google_user_id, authority_state, occurred_at_ms, state)
          VALUES ('later', 'gone', 'active', 1500, 'completed')`);
    db.prepare(SUPERSEDED_BY_EXPIRED_DELETION_SQL).run(
      "claimed",
      "gone",
      "owner",
      1,
      options.now ?? NOW,
      WINDOW,
    );
    return db
      .prepare(HELD_EVENTS_SQL)
      .all()
      .map((row) => row["event_key"]);
  } finally {
    db.close();
  }
}
