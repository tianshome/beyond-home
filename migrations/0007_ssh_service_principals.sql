PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS ssh_service_principals (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  owner_user_id TEXT NOT NULL,
  auth_type TEXT NOT NULL DEFAULT 'private_key_jwt' CHECK (auth_type IN ('private_key_jwt', 'bearer_token')),
  public_jwk_json TEXT,
  token_hash TEXT UNIQUE,
  token_prefix TEXT,
  allowed_principals_json TEXT NOT NULL,
  max_ttl_seconds INTEGER NOT NULL DEFAULT 900 CHECK (max_ttl_seconds >= 60 AND max_ttl_seconds <= 3600),
  allowed_caller_cidrs_json TEXT NOT NULL DEFAULT '[]',
  cert_source_address TEXT,
  allow_pty INTEGER NOT NULL DEFAULT 0 CHECK (allow_pty IN (0, 1)),
  allow_port_forwarding INTEGER NOT NULL DEFAULT 0 CHECK (allow_port_forwarding IN (0, 1)),
  allow_agent_forwarding INTEGER NOT NULL DEFAULT 0 CHECK (allow_agent_forwarding IN (0, 1)),
  allow_user_rc INTEGER NOT NULL DEFAULT 0 CHECK (allow_user_rc IN (0, 1)),
  last_used_at TEXT,
  last_used_ip TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ssh_service_principals_owner
  ON ssh_service_principals(owner_user_id, created_at DESC);

ALTER TABLE ssh_cert_audit ADD COLUMN service_principal_id TEXT;
