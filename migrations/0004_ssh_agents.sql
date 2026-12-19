PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS ssh_agents (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  name TEXT NOT NULL,
  allowed_users_csv TEXT NOT NULL DEFAULT 'root,ubuntu',
  allowed_group_id TEXT,
  created_by_ip TEXT,
  last_seen_at TEXT,
  last_seen_ip TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (allowed_group_id) REFERENCES groups(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ssh_agents_owner ON ssh_agents(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_agents_group ON ssh_agents(allowed_group_id);
