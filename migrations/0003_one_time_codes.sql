PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS one_time_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  code_prefix TEXT NOT NULL,
  user_id TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  code_ttl_seconds INTEGER NOT NULL,
  session_ttl_seconds INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at TEXT,
  used_by_ip TEXT,
  used_by_ua TEXT,
  issued_session_id TEXT,
  revoked_at TEXT,
  created_by_session_id TEXT,
  created_by_ip TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_one_time_codes_user ON one_time_codes(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_one_time_codes_expires ON one_time_codes(expires_at);
