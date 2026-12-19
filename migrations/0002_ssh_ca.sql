PRAGMA foreign_keys = ON;

ALTER TABLE oidc_clients ADD COLUMN token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret';

INSERT OR IGNORE INTO oidc_clients (
  client_id,
  client_secret_hash,
  name,
  redirect_uris_json,
  require_pkce,
  token_endpoint_auth_method,
  created_at,
  updated_at
) VALUES (
  'j7n-ssh-cli',
  '',
  'j7n SSH CLI',
  '["http://127.0.0.1/callback"]',
  1,
  'none',
  strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
  strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
);

ALTER TABLE access_tokens ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS device_codes (
  id TEXT PRIMARY KEY,
  device_code_hash TEXT NOT NULL UNIQUE,
  user_code_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  user_id TEXT,
  amr_json TEXT NOT NULL DEFAULT '[]',
  auth_time INTEGER,
  ip_address TEXT,
  last_polled_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (client_id) REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_status ON device_codes(status);

CREATE TABLE IF NOT EXISTS ssh_cert_audit (
  serial INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  principals_json TEXT NOT NULL,
  pubkey_fingerprint TEXT NOT NULL,
  amr_json TEXT NOT NULL DEFAULT '[]',
  issued_via TEXT NOT NULL,
  ip_address TEXT,
  valid_after INTEGER NOT NULL,
  valid_before INTEGER NOT NULL,
  revoked_at TEXT,
  revoke_reason TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ssh_cert_audit_user ON ssh_cert_audit(user_id);
CREATE INDEX IF NOT EXISTS idx_ssh_cert_audit_revoked ON ssh_cert_audit(revoked_at);
