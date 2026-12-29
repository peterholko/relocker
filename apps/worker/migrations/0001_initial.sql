-- Relocker schema v1 (docs/design.md). The server stores ciphertext,
-- verifiers and access-control state only: no titles, hosts, item types or
-- other plaintext metadata. Timestamps are ISO 8601 UTC strings, which sort
-- and compare correctly as text.

-- One owner. The singleton column makes a second account impossible.
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  singleton INTEGER NOT NULL DEFAULT 1 UNIQUE CHECK (singleton = 1),
  -- Increases with every item write. Sync cursors compare against it, never
  -- against timestamps.
  change_seq INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE keysets (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  kdf_algorithm TEXT NOT NULL CHECK (kdf_algorithm = 'pbkdf2-sha256'),
  kdf_iterations INTEGER NOT NULL CHECK (kdf_iterations BETWEEN 600000 AND 10000000),
  kdf_salt TEXT NOT NULL,
  -- base64url(SHA-256(authKey)). A copy of this row can't sign anyone in.
  auth_verifier TEXT NOT NULL,
  -- Increases with every change to the keyset or its collections. Changes
  -- are compare-and-swap on it, and change_id marks which change won, so a
  -- master password change and a newly added collection can never race.
  version INTEGER NOT NULL DEFAULT 1,
  change_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  -- Set when a future collection-key rotation replaces the keyset.
  revoked_at TEXT
);

CREATE UNIQUE INDEX idx_keysets_active_account ON keysets (account_id) WHERE revoked_at IS NULL;

CREATE TABLE keyset_collections (
  keyset_id TEXT NOT NULL REFERENCES keysets(id),
  collection TEXT NOT NULL CHECK (collection IN ('logins', 'passkeys', 'vault', 'agent')),
  -- AES-256-GCM(muk, collection key); the server can't open it.
  wrapped_key TEXT NOT NULL,
  -- base64url(SHA-256(writeProof)); also the clients' key check value.
  write_verifier TEXT NOT NULL,
  PRIMARY KEY (keyset_id, collection)
);

CREATE TABLE totp_factors (
  account_id TEXT PRIMARY KEY REFERENCES accounts(id),
  -- AES-256-GCM under a key derived from SERVER_KEY_B64. TOTP is an access
  -- factor, not vault confidentiality, so a server-held key is acceptable.
  seed_ciphertext TEXT NOT NULL,
  last_used_step INTEGER,
  failed_count INTEGER NOT NULL DEFAULT 0,
  -- Consecutive lockouts with no successful code in between; each doubles the next.
  lockout_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE web_sessions (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  token_hash TEXT NOT NULL UNIQUE,
  user_agent TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL,
  totp_verified_at TEXT,
  revoked_at TEXT
);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  token_hash TEXT NOT NULL UNIQUE,
  client_type TEXT NOT NULL CHECK (client_type IN ('chrome', 'ios', 'macos', 'agent')),
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);

-- A pending device approval shown to a signed-in browser. Single use.
CREATE TABLE authorization_requests (
  token_hash TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES web_sessions(id),
  client_type TEXT NOT NULL CHECK (client_type IN ('chrome', 'ios', 'macos', 'agent')),
  redirect_uri TEXT NOT NULL,
  state TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  label TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

-- An OAuth authorization code waiting for its PKCE exchange. Single use.
CREATE TABLE authorization_codes (
  code_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  client_type TEXT NOT NULL CHECK (client_type IN ('chrome', 'ios', 'macos', 'agent')),
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  label TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

-- Setup and recovery tokens that have been spent, so a secret left behind
-- in the Worker can't be used twice.
CREATE TABLE used_tokens (
  token_hash TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('setup', 'recovery')),
  used_at TEXT NOT NULL
);

-- Failed-attempt counters per client network and time window. The bucket is
-- an HMAC, so the table holds no IP addresses.
CREATE TABLE auth_throttle (
  bucket TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE items (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  keyset_id TEXT NOT NULL REFERENCES keysets(id),
  collection TEXT NOT NULL CHECK (collection IN ('logins', 'passkeys', 'vault', 'agent')),
  -- Bound into the ciphertext's associated data, so an old ciphertext can't
  -- be served as a newer version.
  row_version INTEGER NOT NULL CHECK (row_version >= 1),
  change_seq INTEGER NOT NULL,
  -- NULL once deleted; the row stays as a tombstone for sync.
  ciphertext TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT,
  CHECK ((deleted_at IS NULL) = (ciphertext IS NOT NULL))
);

CREATE INDEX idx_items_sync ON items (account_id, collection, change_seq);

-- No titles, hosts or other item metadata: who did what to which item ID.
CREATE TABLE audit_events (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  event TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('web_session', 'device', 'system')),
  actor_id TEXT,
  client_type TEXT,
  item_id TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_audit_events_account_created ON audit_events (account_id, created_at);
