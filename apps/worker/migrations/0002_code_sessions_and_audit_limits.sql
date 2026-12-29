-- Device-linking codes remember the web session that made them, so ending that session (signing
-- out, signing other browsers out, a new authenticator, a password change, recovery) ends the
-- codes it made too. Before, a code stayed good for its five minutes whatever happened.
--
-- The table holds only codes waiting at most five minutes for their exchange, so it is made
-- again rather than altered: a code issued while this runs is lost, and that device starts the
-- link again. Running this file twice does no harm, which a database exported without its record
-- of migrations needs (apps/server/src/sqlite-store.ts).
DROP TABLE IF EXISTS authorization_codes;

CREATE TABLE authorization_codes (
  code_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  -- The session that approved the device or showed the link code. A code is traded only while
  -- that session isn't revoked. Nullable so the Worker deployed before this migration keeps
  -- linking until the new one replaces it; the new one refuses a code without a session.
  session_id TEXT REFERENCES web_sessions(id),
  client_type TEXT NOT NULL CHECK (client_type IN ('chrome', 'ios', 'macos', 'agent')),
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  label TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

-- Client-reported events are limited per device or session and day (apps/worker/src/routes/audit.ts),
-- counted with this index.
CREATE INDEX IF NOT EXISTS idx_audit_events_actor_created ON audit_events (actor_id, created_at);
