ALTER TABLE oidc_clients
  ADD COLUMN allowed_scopes_json TEXT NOT NULL DEFAULT '["openid","email","profile","groups"]';

UPDATE oidc_clients
  SET allowed_scopes_json = '["openid","email","profile","groups","ssh:sign"]'
  WHERE client_id = 'j7n-ssh-cli';

ALTER TABLE ssh_agents
  ADD COLUMN allow_group_root INTEGER NOT NULL DEFAULT 0 CHECK (allow_group_root IN (0, 1));
