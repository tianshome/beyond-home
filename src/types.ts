export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAt: number;
  retryAfterSeconds: number;
}

export interface SshLoginSessionCreateInput {
  code: string;
  pollTokenHash: string;
  routerName: string;
  targetUser: string;
  clientIp: string;
  clientVersion: string;
  publicKey: string;
  agentId?: string | null;
  agentIp?: string | null;
  ttlMs: number;
}

export interface SshLoginSessionPublicInfo {
  code: string;
  routerName: string;
  targetUser: string;
  clientIp: string;
  clientVersion: string;
  publicKey: string;
  agentId?: string | null;
  agentIp?: string | null;
  status: "pending" | "approved" | "denied" | "consumed" | "expired";
  createdAt: number;
  expiresAt: number;
}

export interface SshAgentLinkCreateInput {
  code: string;
  pollTokenHash: string;
  routerName: string;
  allowedUsersCsv: string;
  agentIp: string;
  ttlMs: number;
}

export interface SshAgentLinkPublicInfo {
  code: string;
  routerName: string;
  allowedUsersCsv: string;
  agentIp: string;
  status: "pending" | "approved" | "denied" | "consumed" | "expired";
  createdAt: number;
  expiresAt: number;
}

export interface SshLoginSessionWaitResult {
  status: "pending" | "approved" | "denied" | "expired" | "not_found" | "unauthorized";
  resultJson?: string | null;
}

export interface AuthCoordinatorStub {
  checkRateLimit(
    bucketKey: string,
    maxAttempts: number,
    windowMs: number,
  ): Promise<RateLimitResult>;
  storeChallenge(id: string, payloadJson: string, ttlMs: number): Promise<void>;
  consumeChallenge(id: string): Promise<string | null>;
  storeAuthCode(codeHash: string, payloadJson: string, ttlMs: number): Promise<void>;
  consumeAuthCode(codeHash: string): Promise<string | null>;
  recordUniqueNonce(kind: string, key: string, ttlMs: number): Promise<boolean>;
  checkAndRecordTotpStep(userId: string, step: number): Promise<boolean>;
  createSshSession(input: SshLoginSessionCreateInput): Promise<boolean>;
  getSshSession(code: string): Promise<SshLoginSessionPublicInfo | null>;
  resolveSshSession(
    code: string,
    decision: "approved" | "denied",
    resultJson: string | null,
  ): Promise<boolean>;
  waitSshSession(
    code: string,
    pollTokenHash: string,
    waitMs: number,
  ): Promise<SshLoginSessionWaitResult>;
  createSshLinkSession(input: SshAgentLinkCreateInput): Promise<boolean>;
  getSshLinkSession(code: string): Promise<SshAgentLinkPublicInfo | null>;
  resolveSshLinkSession(
    code: string,
    decision: "approved" | "denied",
    resultJson: string | null,
  ): Promise<boolean>;
  waitSshLinkSession(
    code: string,
    pollTokenHash: string,
    waitMs: number,
  ): Promise<SshLoginSessionWaitResult>;
}

export interface AuthCoordinatorNamespace {
  getByName(name: string): AuthCoordinatorStub;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean }>;
  run(): Promise<{ success: boolean; meta: { changes: number; last_row_id?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch<T = unknown>(statements: D1PreparedStatementLike[]): Promise<Array<{ results: T[]; success: boolean }>>;
}

export interface Env {
  DB: D1DatabaseLike;
  AUTH_COORDINATOR: AuthCoordinatorNamespace;
  ISSUER_URL: string;
  RP_ID: string;
  RP_NAME: string;
  ACCESS_TEAM_DOMAIN?: string;
  OIDC_SIGNING_PRIVATE_JWK: string;
  OIDC_SIGNING_PUBLIC_JWK: string;
  SSO_ENCRYPTION_KEY: string;
  ADMIN_API_TOKEN_HASH: string;
  SSH_CA_ED25519_PKCS8_B64: string;
  SSH_CA_ED25519_PUB_RAW_B64: string;
  SSH_AGENT_TOKEN_HASH?: string;
}

export interface UserRow {
  id: string;
  email: string;
  username: string;
  display_name: string;
  password_hash: string | null;
  totp_secret_enc: string | null;
  totp_enabled: number;
  totp_last_step: number;
  status: "active" | "disabled";
  created_at: string;
  updated_at: string;
}

export interface GroupRow {
  id: string;
  name: string;
  description: string;
  created_at: string;
}

export interface WebAuthnCredentialRow {
  id: string;
  user_id: string;
  kind: "passkey" | "u2f";
  name: string;
  public_key: string;
  counter: number;
  transports_json: string;
  device_type: string | null;
  backed_up: number;
  created_at: string;
  last_used_at: string | null;
}

export interface OidcClientRow {
  client_id: string;
  client_secret_hash: string;
  name: string;
  redirect_uris_json: string;
  require_pkce: number;
  token_endpoint_auth_method?: "client_secret" | "none";
  allowed_scopes_json?: string;
  created_at: string;
  updated_at: string;
}

export interface SessionRow {
  id: string;
  token_hash: string;
  user_id: string;
  purpose: "sso" | "enroll";
  amr_json: string;
  auth_time: number;
  expires_at: number;
  created_at: string;
  ip_address: string | null;
  user_agent: string | null;
}

export interface AccessTokenRow {
  id: string;
  token_hash: string;
  user_id: string;
  client_id: string;
  scope: string;
  amr_json: string;
  auth_time?: number;
  expires_at: number;
  created_at: string;
}

export interface DeviceCodeRow {
  id: string;
  device_code_hash: string;
  user_code_hash: string;
  client_id: string;
  scope: string;
  status: "pending" | "approved" | "denied" | "consumed";
  user_id: string | null;
  amr_json: string;
  auth_time: number | null;
  ip_address: string | null;
  last_polled_at: number | null;
  expires_at: number;
  created_at: string;
}

export interface SshCertAuditRow {
  serial: number;
  user_id: string;
  key_id: string;
  principals_json: string;
  pubkey_fingerprint: string;
  amr_json: string;
  issued_via: string;
  service_principal_id?: string | null;
  ip_address: string | null;
  valid_after: number;
  valid_before: number;
  revoked_at: string | null;
  revoke_reason: string | null;
  created_at: string;
}

export interface SshAgentRow {
  id: string;
  token_hash: string;
  token_prefix: string;
  owner_user_id: string;
  hostname: string;
  name: string;
  allowed_users_csv: string;
  allowed_group_id: string | null;
  allow_group_root?: number;
  created_by_ip: string | null;
  last_seen_at: string | null;
  last_seen_ip: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface SshAgentDetailRow extends SshAgentRow {
  owner_email: string;
  owner_display_name: string;
  owner_status: "active" | "disabled";
  allowed_group_name: string | null;
  owner_still_in_group: number;
}

export interface SshServicePrincipalRow {
  id: string;
  name: string;
  owner_user_id: string;
  auth_type: "private_key_jwt" | "bearer_token";
  public_jwk_json: string | null;
  token_hash: string | null;
  token_prefix: string | null;
  allowed_principals_json: string;
  max_ttl_seconds: number;
  allowed_caller_cidrs_json: string;
  cert_source_address: string | null;
  allow_pty: number;
  allow_port_forwarding: number;
  allow_agent_forwarding: number;
  allow_user_rc: number;
  last_used_at: string | null;
  last_used_ip: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface SshServicePrincipalDetailRow extends SshServicePrincipalRow {
  owner_email: string;
  owner_display_name: string;
  owner_status: "active" | "disabled";
}

export interface InviteTokenRow {
  id: string;
  token_hash: string;
  user_id: string;
  created_by: string;
  expires_at: number;
  used_at: string | null;
  created_at: string;
}

export interface PasswordResetTokenRow {
  id: string;
  token_hash: string;
  user_id: string;
  created_by: string;
  created_by_ip: string | null;
  expires_at: number;
  used_at: string | null;
  used_by_ip: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface PasswordResetTokenWithUserRow extends PasswordResetTokenRow {
  user_email: string;
}

export interface RecoveryCodeRow {
  id: string;
  user_id: string;
  code_hash: string;
  used_at: string | null;
  created_at: string;
}

export interface OneTimeCodeRow {
  id: string;
  code_hash: string;
  code_prefix: string;
  user_id: string;
  label: string;
  code_ttl_seconds: number;
  session_ttl_seconds: number;
  expires_at: number;
  used_at: string | null;
  used_by_ip: string | null;
  used_by_ua: string | null;
  issued_session_id: string | null;
  revoked_at: string | null;
  created_by_session_id: string | null;
  created_by_ip: string | null;
  created_at: string;
}

export interface OneTimeCodeWithSessionRow extends OneTimeCodeRow {
  active_session_expires_at: number | null;
}

export interface AuthCodePayload {
  userId: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  authTime: number;
  amr: string[];
  createdAt: number;
  sessionExpiresAt?: number;
}
