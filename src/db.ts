import { randomId, sha256Hex } from "./crypto.ts";
import type {
  AccessTokenRow,
  AuthCoordinatorStub,
  D1DatabaseLike,
  DeviceCodeRow,
  Env,
  GroupRow,
  InviteTokenRow,
  OidcClientRow,
  OneTimeCodeRow,
  OneTimeCodeWithSessionRow,
  PasswordResetTokenRow,
  PasswordResetTokenWithUserRow,
  RecoveryCodeRow,
  SessionRow,
  SshAgentDetailRow,
  SshAgentRow,
  SshCertAuditRow,
  SshServicePrincipalDetailRow,
  UserRow,
  WebAuthnCredentialRow,
} from "./types.ts";

export function normalizeRateLimitIp(clientIp: string): string {
  let raw = (clientIp || "unknown").trim().toLowerCase();
  if (!raw) return "unknown";
  // Strip IPv6 brackets and zone IDs (e.g. [fe80::1%eth0])
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  const zoneIdx = raw.indexOf("%");
  if (zoneIdx >= 0) {
    raw = raw.slice(0, zoneIdx);
  }
  // IPv4-mapped IPv6 (e.g. ::ffff:203.0.113.1) -> IPv4
  const mappedMatch = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(raw);
  if (mappedMatch && mappedMatch[1]) {
    return mappedMatch[1];
  }
  // Canonicalize IPv6 addresses to /64 prefix to prevent trivial /128 rotation bypass
  if (raw.includes(":")) {
    const halves = raw.split("::");
    if (halves.length > 2) return raw;
    const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
    const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
    if (missing < 0 || (halves.length === 1 && left.length !== 8)) {
      return raw;
    }
    const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
    if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) {
      return raw;
    }
    const prefix4 = groups.slice(0, 4).map((g) => g.padStart(4, "0"));
    return `${prefix4.join(":")}::/64`;
  }
  return raw;
}

export function getIpCoordinator(env: Env, clientIp: string): AuthCoordinatorStub {
  const normalized = normalizeRateLimitIp(clientIp);
  return env.AUTH_COORDINATOR.getByName(`ip:${normalized}`);
}

export function getUserCoordinator(env: Env, userIdOrIdentifier: string): AuthCoordinatorStub {
  const normalized = userIdOrIdentifier.trim().toLowerCase();
  return env.AUTH_COORDINATOR.getByName(`user:${normalized}`);
}

export async function getCodeCoordinator(env: Env, codeHash: string): Promise<AuthCoordinatorStub> {
  const prefix = codeHash.slice(0, 12);
  return env.AUTH_COORDINATOR.getByName(`code:${prefix}`);
}

export async function getChallengeCoordinator(
  env: Env,
  challengeId: string,
): Promise<AuthCoordinatorStub> {
  const digest = await sha256Hex(challengeId);
  return env.AUTH_COORDINATOR.getByName(`code:${digest.slice(0, 12)}`);
}

export function getSshSessionCoordinator(env: Env, normalizedCode: string): AuthCoordinatorStub {
  return env.AUTH_COORDINATOR.getByName(`ssh:${normalizedCode}`);
}

export function getSshLinkCoordinator(env: Env, normalizedCode: string): AuthCoordinatorStub {
  return env.AUTH_COORDINATOR.getByName(`ssh-link:${normalizedCode}`);
}

export async function findUserByIdentifier(
  db: D1DatabaseLike,
  identifier: string,
): Promise<UserRow | null> {
  const trimmed = identifier.trim();
  if (!trimmed) return null;
  return db
    .prepare(
      "SELECT * FROM users WHERE (email = ? OR username = ?) AND status = 'active' LIMIT 1",
    )
    .bind(trimmed, trimmed)
    .first<UserRow>();
}

export async function findUserById(db: D1DatabaseLike, userId: string): Promise<UserRow | null> {
  return db
    .prepare("SELECT * FROM users WHERE id = ? LIMIT 1")
    .bind(userId)
    .first<UserRow>();
}

export async function getUserGroups(db: D1DatabaseLike, userId: string): Promise<string[]> {
  const groups = await getUserGroupsWithDetails(db, userId);
  return groups.map((r) => r.name);
}

export async function getUserGroupsWithDetails(
  db: D1DatabaseLike,
  userId: string,
): Promise<GroupRow[]> {
  const res = await db
    .prepare(
      `SELECT g.id, g.name, g.description, g.created_at FROM groups g
       INNER JOIN user_groups ug ON ug.group_id = g.id
       WHERE ug.user_id = ?
       ORDER BY g.name ASC`,
    )
    .bind(userId)
    .all<GroupRow>();
  return res.results;
}

export async function userBelongsToGroupId(
  db: D1DatabaseLike,
  userId: string,
  groupId: string,
): Promise<GroupRow | null> {
  return db
    .prepare(
      `SELECT g.id, g.name, g.description, g.created_at FROM groups g
       INNER JOIN user_groups ug ON ug.group_id = g.id
       WHERE ug.user_id = ? AND g.id = ?
       LIMIT 1`,
    )
    .bind(userId, groupId)
    .first<GroupRow>();
}

export async function listUserCredentials(
  db: D1DatabaseLike,
  userId: string,
): Promise<WebAuthnCredentialRow[]> {
  const res = await db
    .prepare(
      "SELECT * FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC",
    )
    .bind(userId)
    .all<WebAuthnCredentialRow>();
  return res.results;
}

export async function findCredentialById(
  db: D1DatabaseLike,
  credentialId: string,
): Promise<WebAuthnCredentialRow | null> {
  return db
    .prepare("SELECT * FROM webauthn_credentials WHERE id = ? LIMIT 1")
    .bind(credentialId)
    .first<WebAuthnCredentialRow>();
}

export async function findOidcClient(
  db: D1DatabaseLike,
  clientId: string,
): Promise<OidcClientRow | null> {
  return db
    .prepare("SELECT * FROM oidc_clients WHERE client_id = ? LIMIT 1")
    .bind(clientId)
    .first<OidcClientRow>();
}

export async function createSession(
  db: D1DatabaseLike,
  opts: {
    id?: string;
    tokenHash: string;
    userId: string;
    purpose: "sso" | "enroll";
    amr: string[];
    authTime: number;
    expiresAt: number;
    ipAddress: string | null;
    userAgent: string | null;
  },
): Promise<string> {
  const id = opts.id ?? randomId();
  await db
    .prepare(
      `INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      opts.tokenHash,
      opts.userId,
      opts.purpose,
      JSON.stringify(opts.amr),
      opts.authTime,
      opts.expiresAt,
      new Date().toISOString(),
      opts.ipAddress,
      opts.userAgent ? opts.userAgent.slice(0, 256) : null,
    )
    .run();
  return id;
}

export async function findActiveSession(
  db: D1DatabaseLike,
  tokenHash: string,
  purpose: "sso" | "enroll",
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<SessionRow | null> {
  return db
    .prepare(
      "SELECT * FROM sessions WHERE token_hash = ? AND purpose = ? AND expires_at > ? LIMIT 1",
    )
    .bind(tokenHash, purpose, nowSeconds)
    .first<SessionRow>();
}

export async function deleteSessionByHash(
  db: D1DatabaseLike,
  tokenHash: string,
): Promise<void> {
  await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
}

export async function deleteAllUserSessions(db: D1DatabaseLike, userId: string): Promise<void> {
  await db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId).run();
}

export async function deleteUserEnrollSessions(db: D1DatabaseLike, userId: string): Promise<number> {
  const res = await db
    .prepare("DELETE FROM sessions WHERE user_id = ? AND purpose = 'enroll'")
    .bind(userId)
    .run();
  return res.meta.changes;
}

export async function deleteUserAccessTokens(db: D1DatabaseLike, userId: string): Promise<number> {
  const res = await db
    .prepare("DELETE FROM access_tokens WHERE user_id = ?")
    .bind(userId)
    .run();
  return res.meta.changes;
}

export async function listActiveUserSessions(
  db: D1DatabaseLike,
  userId: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<SessionRow[]> {
  const res = await db
    .prepare(
      `SELECT * FROM sessions
       WHERE user_id = ? AND purpose = 'sso' AND expires_at > ?
       ORDER BY created_at DESC`,
    )
    .bind(userId, nowSeconds)
    .all<SessionRow>();
  return res.results;
}

export async function deleteUserSessionById(
  db: D1DatabaseLike,
  userId: string,
  sessionId: string,
): Promise<boolean> {
  const res = await db
    .prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
    .bind(sessionId, userId)
    .run();
  return res.meta.changes > 0;
}

export async function deleteOtherUserSessions(
  db: D1DatabaseLike,
  userId: string,
  keepSessionId: string,
): Promise<number> {
  const res = await db
    .prepare("DELETE FROM sessions WHERE user_id = ? AND purpose = 'sso' AND id != ?")
    .bind(userId, keepSessionId)
    .run();
  return res.meta.changes;
}

export async function createOneTimeCode(
  db: D1DatabaseLike,
  opts: {
    codeHash: string;
    codePrefix: string;
    userId: string;
    label: string;
    codeTtlSeconds: number;
    sessionTtlSeconds: number;
    expiresAt: number;
    createdBySessionId: string | null;
    createdByIp: string | null;
  },
): Promise<{ id: string; createdAt: string }> {
  const id = randomId();
  const createdAt = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO one_time_codes (
         id, code_hash, code_prefix, user_id, label,
         code_ttl_seconds, session_ttl_seconds, expires_at,
         created_by_session_id, created_by_ip, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      opts.codeHash,
      opts.codePrefix,
      opts.userId,
      opts.label,
      opts.codeTtlSeconds,
      opts.sessionTtlSeconds,
      opts.expiresAt,
      opts.createdBySessionId,
      opts.createdByIp,
      createdAt,
    )
    .run();
  return { id, createdAt };
}

export async function findOneTimeCodeByHash(
  db: D1DatabaseLike,
  codeHash: string,
): Promise<OneTimeCodeRow | null> {
  return db
    .prepare("SELECT * FROM one_time_codes WHERE code_hash = ? LIMIT 1")
    .bind(codeHash)
    .first<OneTimeCodeRow>();
}

export async function findOneTimeCodeById(
  db: D1DatabaseLike,
  id: string,
): Promise<OneTimeCodeRow | null> {
  return db
    .prepare("SELECT * FROM one_time_codes WHERE id = ? LIMIT 1")
    .bind(id)
    .first<OneTimeCodeRow>();
}

export async function consumeOneTimeCode(
  db: D1DatabaseLike,
  opts: {
    id: string;
    sessionId: string;
    ipAddress: string | null;
    userAgent: string | null;
    nowSeconds: number;
  },
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE one_time_codes
       SET used_at = ?, used_by_ip = ?, used_by_ua = ?, issued_session_id = ?
       WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
    )
    .bind(
      new Date().toISOString(),
      opts.ipAddress,
      opts.userAgent ? opts.userAgent.slice(0, 256) : null,
      opts.sessionId,
      opts.id,
      opts.nowSeconds,
    )
    .run();
  return res.meta.changes === 1;
}

export async function listUserOneTimeCodes(
  db: D1DatabaseLike,
  userId: string,
  limit = 20,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<OneTimeCodeWithSessionRow[]> {
  const boundedLimit = Math.min(Math.max(limit, 1), 100);
  const res = await db
    .prepare(
      `SELECT otc.*, s.expires_at AS active_session_expires_at
       FROM one_time_codes otc
       LEFT JOIN sessions s ON s.id = otc.issued_session_id AND s.expires_at > ?
       WHERE otc.user_id = ?
       ORDER BY otc.created_at DESC
       LIMIT ?`,
    )
    .bind(nowSeconds, userId, boundedLimit)
    .all<OneTimeCodeWithSessionRow>();
  return res.results;
}

export async function listOneTimeCodesAdmin(
  db: D1DatabaseLike,
  opts: { userId?: string; limit?: number } = {},
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<OneTimeCodeWithSessionRow[]> {
  const boundedLimit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
  if (opts.userId) {
    return listUserOneTimeCodes(db, opts.userId, boundedLimit, nowSeconds);
  }
  const res = await db
    .prepare(
      `SELECT otc.*, s.expires_at AS active_session_expires_at
       FROM one_time_codes otc
       LEFT JOIN sessions s ON s.id = otc.issued_session_id AND s.expires_at > ?
       ORDER BY otc.created_at DESC
       LIMIT ?`,
    )
    .bind(nowSeconds, boundedLimit)
    .all<OneTimeCodeWithSessionRow>();
  return res.results;
}

export async function revokeOneTimeCode(
  db: D1DatabaseLike,
  opts: { id: string; userId?: string },
): Promise<{ ok: boolean; deletedSession: boolean; row?: OneTimeCodeRow }> {
  const row = await findOneTimeCodeById(db, opts.id);
  if (!row || (opts.userId && row.user_id !== opts.userId)) {
    return { ok: false, deletedSession: false };
  }
  const nowIso = new Date().toISOString();
  await db
    .prepare("UPDATE one_time_codes SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?")
    .bind(nowIso, row.id)
    .run();
  let deletedSession = false;
  if (row.issued_session_id) {
    const delRes = await db
      .prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
      .bind(row.issued_session_id, row.user_id)
      .run();
    deletedSession = delRes.meta.changes > 0;
  }
  return { ok: true, deletedSession, row };
}

export async function storeAccessToken(
  db: D1DatabaseLike,
  opts: {
    tokenHash: string;
    userId: string;
    clientId: string;
    scope: string;
    amr: string[];
    authTime?: number;
    expiresAt: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO access_tokens (id, token_hash, user_id, client_id, scope, amr_json, auth_time, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      randomId(),
      opts.tokenHash,
      opts.userId,
      opts.clientId,
      opts.scope,
      JSON.stringify(opts.amr),
      opts.authTime ?? Math.floor(Date.now() / 1000),
      opts.expiresAt,
      new Date().toISOString(),
    )
    .run();
}

export async function findActiveAccessToken(
  db: D1DatabaseLike,
  tokenHash: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<AccessTokenRow | null> {
  return db
    .prepare("SELECT * FROM access_tokens WHERE token_hash = ? AND expires_at > ? LIMIT 1")
    .bind(tokenHash, nowSeconds)
    .first<AccessTokenRow>();
}

export async function findValidInviteToken(
  db: D1DatabaseLike,
  tokenHash: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<InviteTokenRow | null> {
  return db
    .prepare(
      "SELECT * FROM invite_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? LIMIT 1",
    )
    .bind(tokenHash, nowSeconds)
    .first<InviteTokenRow>();
}

export async function markInviteTokenUsed(
  db: D1DatabaseLike,
  tokenId: string,
): Promise<boolean> {
  const res = await db
    .prepare("UPDATE invite_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL")
    .bind(new Date().toISOString(), tokenId)
    .run();
  return res.meta.changes > 0;
}

export async function createPasswordResetToken(
  db: D1DatabaseLike,
  opts: {
    tokenHash: string;
    userId: string;
    createdBy: string;
    createdByIp: string | null;
    expiresAt: number;
  },
): Promise<{ id: string; createdAt: string }> {
  const id = randomId();
  const createdAt = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO password_reset_tokens (
         id, token_hash, user_id, created_by, created_by_ip, expires_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(id, opts.tokenHash, opts.userId, opts.createdBy, opts.createdByIp, opts.expiresAt, createdAt)
    .run();
  return { id, createdAt };
}

export async function findValidPasswordResetToken(
  db: D1DatabaseLike,
  tokenHash: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<PasswordResetTokenRow | null> {
  return db
    .prepare(
      `SELECT * FROM password_reset_tokens
       WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
       LIMIT 1`,
    )
    .bind(tokenHash, nowSeconds)
    .first<PasswordResetTokenRow>();
}

export async function findPasswordResetTokenById(
  db: D1DatabaseLike,
  id: string,
): Promise<PasswordResetTokenRow | null> {
  return db
    .prepare("SELECT * FROM password_reset_tokens WHERE id = ? LIMIT 1")
    .bind(id)
    .first<PasswordResetTokenRow>();
}

export async function consumePasswordResetToken(
  db: D1DatabaseLike,
  opts: {
    id: string;
    ipAddress: string | null;
    nowSeconds: number;
  },
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE password_reset_tokens
       SET used_at = ?, used_by_ip = ?
       WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
    )
    .bind(new Date().toISOString(), opts.ipAddress, opts.id, opts.nowSeconds)
    .run();
  return res.meta.changes === 1;
}

export async function revokeOtherPasswordResetTokens(
  db: D1DatabaseLike,
  userId: string,
  excludeId: string,
): Promise<number> {
  const res = await db
    .prepare(
      `UPDATE password_reset_tokens
       SET revoked_at = COALESCE(revoked_at, ?)
       WHERE user_id = ? AND id != ? AND used_at IS NULL AND revoked_at IS NULL`,
    )
    .bind(new Date().toISOString(), userId, excludeId)
    .run();
  return res.meta.changes;
}

export async function revokeAllPendingPasswordResetTokens(
  db: D1DatabaseLike,
  userId: string,
): Promise<number> {
  const res = await db
    .prepare(
      `UPDATE password_reset_tokens
       SET revoked_at = COALESCE(revoked_at, ?)
       WHERE user_id = ? AND used_at IS NULL AND revoked_at IS NULL`,
    )
    .bind(new Date().toISOString(), userId)
    .run();
  return res.meta.changes;
}

export async function revokePasswordResetTokenById(
  db: D1DatabaseLike,
  id: string,
): Promise<{
  status: "revoked" | "already_revoked" | "already_used" | "not_found";
  row?: PasswordResetTokenRow;
  revokedAt?: string;
}> {
  const row = await findPasswordResetTokenById(db, id);
  if (!row) {
    return { status: "not_found" };
  }
  if (row.used_at) {
    return { status: "already_used", row };
  }
  if (row.revoked_at) {
    return { status: "already_revoked", row, revokedAt: row.revoked_at };
  }
  const nowIso = new Date().toISOString();
  const res = await db
    .prepare(
      `UPDATE password_reset_tokens
       SET revoked_at = ?
       WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`,
    )
    .bind(nowIso, row.id)
    .run();
  if (res.meta.changes === 1) {
    return { status: "revoked", row, revokedAt: nowIso };
  }
  const latest = await findPasswordResetTokenById(db, id);
  if (!latest) {
    return { status: "not_found" };
  }
  if (latest.used_at) {
    return { status: "already_used", row: latest };
  }
  return { status: "already_revoked", row: latest, revokedAt: latest.revoked_at ?? undefined };
}

export async function listPasswordResetTokensAdmin(
  db: D1DatabaseLike,
  opts: { userId?: string; limit?: number } = {},
): Promise<PasswordResetTokenWithUserRow[]> {
  const boundedLimit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
  if (opts.userId) {
    const res = await db
      .prepare(
        `SELECT prt.*, u.email AS user_email
         FROM password_reset_tokens prt
         INNER JOIN users u ON u.id = prt.user_id
         WHERE prt.user_id = ?
         ORDER BY prt.created_at DESC
         LIMIT ?`,
      )
      .bind(opts.userId, boundedLimit)
      .all<PasswordResetTokenWithUserRow>();
    return res.results;
  }
  const res = await db
    .prepare(
      `SELECT prt.*, u.email AS user_email
       FROM password_reset_tokens prt
       INNER JOIN users u ON u.id = prt.user_id
       ORDER BY prt.created_at DESC
       LIMIT ?`,
    )
    .bind(boundedLimit)
    .all<PasswordResetTokenWithUserRow>();
  return res.results;
}

export async function updateTotpLastStepIfGreater(
  db: D1DatabaseLike,
  userId: string,
  step: number,
): Promise<boolean> {
  const res = await db
    .prepare("UPDATE users SET totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_last_step < ?")
    .bind(step, new Date().toISOString(), userId, step)
    .run();
  return res.meta.changes > 0;
}

export async function consumeRecoveryCode(
  db: D1DatabaseLike,
  userId: string,
  codeHash: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      "SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL LIMIT 1",
    )
    .bind(userId, codeHash)
    .first<Pick<RecoveryCodeRow, "id">>();
  if (!row) return false;
  const res = await db
    .prepare("UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL")
    .bind(new Date().toISOString(), row.id)
    .run();
  return res.meta.changes > 0;
}

export async function countUnusedRecoveryCodes(
  db: D1DatabaseLike,
  userId: string,
): Promise<number> {
  const row = await db
    .prepare("SELECT COUNT(*) AS cnt FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
    .bind(userId)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

export async function replaceRecoveryCodes(
  db: D1DatabaseLike,
  userId: string,
  codeHashes: string[],
): Promise<void> {
  const now = new Date().toISOString();
  const stmts = [
    db.prepare("DELETE FROM recovery_codes WHERE user_id = ?").bind(userId),
    ...codeHashes.map((codeHash) =>
      db
        .prepare(
          "INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)",
        )
        .bind(randomId(), userId, codeHash, now),
    ),
  ];
  await db.batch(stmts);
}

export async function ensureGroup(
  db: D1DatabaseLike,
  name: string,
  description = "",
): Promise<GroupRow> {
  const existing = await db
    .prepare("SELECT * FROM groups WHERE name = ? LIMIT 1")
    .bind(name)
    .first<GroupRow>();
  if (existing) return existing;
  const id = randomId();
  const createdAt = new Date().toISOString();
  await db
    .prepare("INSERT INTO groups (id, name, description, created_at) VALUES (?, ?, ?, ?)")
    .bind(id, name, description, createdAt)
    .run();
  return { id, name, description, created_at: createdAt };
}

export async function assignUserToGroup(
  db: D1DatabaseLike,
  userId: string,
  groupName: string,
): Promise<void> {
  const group = await ensureGroup(db, groupName);
  await db
    .prepare(
      "INSERT OR IGNORE INTO user_groups (user_id, group_id, created_at) VALUES (?, ?, ?)",
    )
    .bind(userId, group.id, new Date().toISOString())
    .run();
}

export async function writeAuditLog(
  db: D1DatabaseLike,
  opts: {
    eventType: string;
    userId?: string | null;
    actor?: string | null;
    ipAddress?: string | null;
    metadata?: Record<string, unknown>;
  },
): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO audit_logs (id, event_type, user_id, actor, ip_address, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        randomId(),
        opts.eventType,
        opts.userId ?? null,
        opts.actor ?? null,
        opts.ipAddress ?? null,
        JSON.stringify(opts.metadata ?? {}),
        new Date().toISOString(),
      )
      .run();
  } catch {
    // Audit log failures should not break auth responses.
  }
}

export function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

export async function createDeviceCode(
  db: D1DatabaseLike,
  opts: {
    deviceCodeHash: string;
    userCodeHash: string;
    clientId: string;
    scope: string;
    ipAddress: string | null;
    expiresAt: number;
  },
): Promise<string> {
  const id = randomId();
  await db
    .prepare(
      `INSERT INTO device_codes (id, device_code_hash, user_code_hash, client_id, scope, status, ip_address, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
    )
    .bind(
      id,
      opts.deviceCodeHash,
      opts.userCodeHash,
      opts.clientId,
      opts.scope,
      opts.ipAddress,
      opts.expiresAt,
      new Date().toISOString(),
    )
    .run();
  return id;
}

export async function findDeviceCodeByDeviceHash(
  db: D1DatabaseLike,
  deviceCodeHash: string,
): Promise<DeviceCodeRow | null> {
  return db
    .prepare("SELECT * FROM device_codes WHERE device_code_hash = ? LIMIT 1")
    .bind(deviceCodeHash)
    .first<DeviceCodeRow>();
}

export async function findDeviceCodeByUserHash(
  db: D1DatabaseLike,
  userCodeHash: string,
): Promise<DeviceCodeRow | null> {
  return db
    .prepare("SELECT * FROM device_codes WHERE user_code_hash = ? LIMIT 1")
    .bind(userCodeHash)
    .first<DeviceCodeRow>();
}

export async function updateDeviceCodePollTime(
  db: D1DatabaseLike,
  id: string,
  polledAtMs: number,
): Promise<void> {
  await db
    .prepare("UPDATE device_codes SET last_polled_at = ? WHERE id = ?")
    .bind(polledAtMs, id)
    .run();
}

export async function decideDeviceCode(
  db: D1DatabaseLike,
  opts: {
    id: string;
    decision: "approved" | "denied";
    userId: string;
    amr: string[];
    authTime: number;
    nowSeconds: number;
  },
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE device_codes
       SET status = ?, user_id = ?, amr_json = ?, auth_time = ?
       WHERE id = ? AND status = 'pending' AND expires_at > ?`,
    )
    .bind(
      opts.decision,
      opts.userId,
      JSON.stringify(opts.amr),
      opts.authTime,
      opts.id,
      opts.nowSeconds,
    )
    .run();
  return res.meta.changes === 1;
}

export async function consumeApprovedDeviceCode(
  db: D1DatabaseLike,
  id: string,
  nowSeconds: number,
  polledAtMs: number,
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE device_codes
       SET status = 'consumed', last_polled_at = ?
       WHERE id = ? AND status = 'approved' AND expires_at > ?`,
    )
    .bind(polledAtMs, id, nowSeconds)
    .run();
  return res.meta.changes === 1;
}

export async function allocateSshCertAuditRow(
  db: D1DatabaseLike,
  opts: {
    userId: string;
    principals: string[];
    pubkeyFingerprint: string;
    amr: string[];
    issuedVia: string;
    servicePrincipalId?: string | null;
    ipAddress: string | null;
    validAfter: number;
    validBefore: number;
  },
): Promise<number> {
  const row = await db
    .prepare(
      `INSERT INTO ssh_cert_audit (user_id, key_id, principals_json, pubkey_fingerprint, amr_json, issued_via, service_principal_id, ip_address, valid_after, valid_before, created_at)
       VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)
       RETURNING serial`,
    )
    .bind(
      opts.userId,
      JSON.stringify(opts.principals),
      opts.pubkeyFingerprint,
      JSON.stringify(opts.amr),
      opts.issuedVia,
      opts.servicePrincipalId ?? null,
      opts.ipAddress,
      opts.validAfter,
      opts.validBefore,
      new Date().toISOString(),
    )
    .first<{ serial: number }>();
  if (!row || !Number.isInteger(row.serial)) {
    throw new Error("Failed to allocate monotonic SSH certificate serial");
  }
  return row.serial;
}

export async function updateSshCertKeyId(
  db: D1DatabaseLike,
  serial: number,
  keyId: string,
): Promise<void> {
  await db
    .prepare("UPDATE ssh_cert_audit SET key_id = ? WHERE serial = ?")
    .bind(keyId, serial)
    .run();
}

export async function revokeSshCertBySerial(
  db: D1DatabaseLike,
  serial: number,
  reason: string,
): Promise<{ ok: boolean; revokedAt?: string }> {
  const revokedAt = new Date().toISOString();
  const res = await db
    .prepare(
      "UPDATE ssh_cert_audit SET revoked_at = ?, revoke_reason = ? WHERE serial = ? AND revoked_at IS NULL",
    )
    .bind(revokedAt, reason.slice(0, 256), serial)
    .run();
  if (res.meta.changes === 1) {
    return { ok: true, revokedAt };
  }
  return { ok: false };
}

export async function findSshCertBySerial(
  db: D1DatabaseLike,
  serial: number,
): Promise<SshCertAuditRow | null> {
  return db
    .prepare("SELECT * FROM ssh_cert_audit WHERE serial = ? LIMIT 1")
    .bind(serial)
    .first<SshCertAuditRow>();
}

export async function listSshCertAudits(
  db: D1DatabaseLike,
  opts: { userId?: string; activeOnly?: boolean; limit?: number } = {},
): Promise<SshCertAuditRow[]> {
  const clauses: string[] = [];
  const params: unknown[] = [];
  if (opts.userId) {
    clauses.push("user_id = ?");
    params.push(opts.userId);
  }
  if (opts.activeOnly) {
    clauses.push("revoked_at IS NULL AND valid_before > ?");
    params.push(Math.floor(Date.now() / 1000));
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(opts.limit ?? 100, 1), 500);
  params.push(limit);
  const res = await db
    .prepare(`SELECT * FROM ssh_cert_audit ${where} ORDER BY serial DESC LIMIT ?`)
    .bind(...params)
    .all<SshCertAuditRow>();
  return res.results;
}

export async function listRevokedSshSerials(db: D1DatabaseLike): Promise<number[]> {
  const res = await db
    .prepare("SELECT serial FROM ssh_cert_audit WHERE revoked_at IS NOT NULL ORDER BY serial ASC")
    .all<{ serial: number }>();
  return res.results.map((r) => Number(r.serial));
}

const ALLOWED_OS_USER_RE = /^[a-zA-Z0-9._-]{1,32}$/;

export function parseAllowedUsersCsv(csv: string): string[] {
  return Array.from(
    new Set(
      csv
        .split(",")
        .map((u) => u.trim())
        .filter((u) => ALLOWED_OS_USER_RE.test(u)),
    ),
  );
}

export function normalizeAllowedUsersInput(
  input: unknown,
  fallback: string[] = ["root", "ubuntu"],
): { ok: true; users: string[]; csv: string } | { ok: false; error: string } {
  let rawList: string[];
  if (input === undefined || input === null || input === "") {
    rawList = fallback;
  } else if (Array.isArray(input)) {
    rawList = input.map((item) => (typeof item === "string" ? item.trim() : ""));
  } else if (typeof input === "string") {
    rawList = input.split(",").map((u) => u.trim());
  } else {
    return { ok: false, error: "allowedUsers must be a string or array of usernames." };
  }

  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const item of rawList) {
    if (!item) continue;
    if (!ALLOWED_OS_USER_RE.test(item)) {
      return { ok: false, error: `Invalid OS username in allowedUsers: ${item}` };
    }
    if (!seen.has(item)) {
      seen.add(item);
      deduped.push(item);
    }
  }
  if (deduped.length === 0) {
    return { ok: false, error: "At least one allowed OS username is required." };
  }
  if (deduped.length > 16) {
    return { ok: false, error: "At most 16 allowed OS usernames are supported." };
  }
  return { ok: true, users: deduped, csv: deduped.join(",") };
}

export async function hasAnyActiveSshAgents(db: D1DatabaseLike): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS found
       FROM ssh_agents a
       INNER JOIN users u ON u.id = a.owner_user_id
       WHERE a.revoked_at IS NULL AND u.status = 'active'
       LIMIT 1`,
    )
    .first<{ found: number }>();
  return Boolean(row);
}

export async function createSshAgent(
  db: D1DatabaseLike,
  opts: {
    id: string;
    tokenHash: string;
    tokenPrefix: string;
    ownerUserId: string;
    hostname: string;
    name: string;
    allowedUsersCsv: string;
    allowedGroupId: string | null;
    allowGroupRoot?: boolean;
    createdByIp: string | null;
  },
): Promise<{ createdAt: string }> {
  const nowIso = new Date().toISOString();
  const allowGroupRoot = opts.allowedGroupId && opts.allowGroupRoot ? 1 : 0;
  await db
    .prepare(
      `INSERT INTO ssh_agents (
         id, token_hash, token_prefix, owner_user_id, hostname, name,
         allowed_users_csv, allowed_group_id, allow_group_root, created_by_ip,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      opts.id,
      opts.tokenHash,
      opts.tokenPrefix,
      opts.ownerUserId,
      opts.hostname,
      opts.name,
      opts.allowedUsersCsv,
      opts.allowedGroupId,
      allowGroupRoot,
      opts.createdByIp,
      nowIso,
      nowIso,
    )
    .run();
  return { createdAt: nowIso };
}

export async function deleteSshAgentHard(db: D1DatabaseLike, agentId: string): Promise<void> {
  await db.prepare("DELETE FROM ssh_agents WHERE id = ?").bind(agentId).run();
}

export async function findActiveSshAgentByTokenHash(
  db: D1DatabaseLike,
  tokenHash: string,
): Promise<SshAgentRow | null> {
  return db
    .prepare(
      `SELECT a.*
       FROM ssh_agents a
       INNER JOIN users u ON u.id = a.owner_user_id
       WHERE a.token_hash = ? AND a.revoked_at IS NULL AND u.status = 'active'
       LIMIT 1`,
    )
    .bind(tokenHash)
    .first<SshAgentRow>();
}

export async function findSshAgentDetailById(
  db: D1DatabaseLike,
  agentId: string,
): Promise<SshAgentDetailRow | null> {
  return db
    .prepare(
      `SELECT a.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status,
              g.name AS allowed_group_name,
              CASE
                WHEN a.allowed_group_id IS NOT NULL AND EXISTS (
                  SELECT 1 FROM user_groups ug
                  WHERE ug.user_id = a.owner_user_id AND ug.group_id = a.allowed_group_id
                ) THEN 1
                ELSE 0
              END AS owner_still_in_group
       FROM ssh_agents a
       INNER JOIN users u ON u.id = a.owner_user_id
       LEFT JOIN groups g ON g.id = a.allowed_group_id
       WHERE a.id = ?
       LIMIT 1`,
    )
    .bind(agentId)
    .first<SshAgentDetailRow>();
}

export async function touchSshAgentLastSeen(
  db: D1DatabaseLike,
  agentId: string,
  ipAddress: string | null,
): Promise<void> {
  await db
    .prepare("UPDATE ssh_agents SET last_seen_at = ?, last_seen_ip = ? WHERE id = ?")
    .bind(new Date().toISOString(), ipAddress ? ipAddress.slice(0, 64) : null, agentId)
    .run();
}

export async function listUserOwnedSshAgents(
  db: D1DatabaseLike,
  ownerUserId: string,
): Promise<SshAgentDetailRow[]> {
  const res = await db
    .prepare(
      `SELECT a.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status,
              g.name AS allowed_group_name,
              CASE
                WHEN a.allowed_group_id IS NOT NULL AND EXISTS (
                  SELECT 1 FROM user_groups ug
                  WHERE ug.user_id = a.owner_user_id AND ug.group_id = a.allowed_group_id
                ) THEN 1
                ELSE 0
              END AS owner_still_in_group
       FROM ssh_agents a
       INNER JOIN users u ON u.id = a.owner_user_id
       LEFT JOIN groups g ON g.id = a.allowed_group_id
       WHERE a.owner_user_id = ? AND a.revoked_at IS NULL
       ORDER BY a.created_at DESC`,
    )
    .bind(ownerUserId)
    .all<SshAgentDetailRow>();
  return res.results;
}

export async function listGroupSharedSshAgentsForUser(
  db: D1DatabaseLike,
  userId: string,
): Promise<SshAgentDetailRow[]> {
  const res = await db
    .prepare(
      `SELECT a.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status,
              g.name AS allowed_group_name,
              1 AS owner_still_in_group
       FROM ssh_agents a
       INNER JOIN users u ON u.id = a.owner_user_id
       INNER JOIN groups g ON g.id = a.allowed_group_id
       WHERE a.revoked_at IS NULL
         AND a.owner_user_id != ?
         AND u.status = 'active'
         AND a.allowed_group_id IS NOT NULL
         AND EXISTS (
           SELECT 1 FROM user_groups ug_me
           WHERE ug_me.user_id = ? AND ug_me.group_id = a.allowed_group_id
         )
         AND EXISTS (
           SELECT 1 FROM user_groups ug_owner
           WHERE ug_owner.user_id = a.owner_user_id AND ug_owner.group_id = a.allowed_group_id
         )
       ORDER BY a.name ASC, a.created_at DESC`,
    )
    .bind(userId, userId)
    .all<SshAgentDetailRow>();
  return res.results;
}

export async function updateUserSshAgent(
  db: D1DatabaseLike,
  opts: {
    id: string;
    ownerUserId: string;
    name: string;
    allowedUsersCsv: string;
    allowedGroupId: string | null;
    allowGroupRoot?: boolean;
  },
): Promise<boolean> {
  const allowGroupRoot = opts.allowedGroupId && opts.allowGroupRoot ? 1 : 0;
  const res = await db
    .prepare(
      `UPDATE ssh_agents
       SET name = ?, allowed_users_csv = ?, allowed_group_id = ?, allow_group_root = ?, updated_at = ?
       WHERE id = ? AND owner_user_id = ? AND revoked_at IS NULL`,
    )
    .bind(
      opts.name,
      opts.allowedUsersCsv,
      opts.allowedGroupId,
      allowGroupRoot,
      new Date().toISOString(),
      opts.id,
      opts.ownerUserId,
    )
    .run();
  return res.meta.changes === 1;
}

export async function revokeUserSshAgent(
  db: D1DatabaseLike,
  opts: {
    id: string;
    ownerUserId: string;
  },
): Promise<boolean> {
  const nowIso = new Date().toISOString();
  const res = await db
    .prepare(
      `UPDATE ssh_agents
       SET revoked_at = ?, updated_at = ?
       WHERE id = ? AND owner_user_id = ? AND revoked_at IS NULL`,
    )
    .bind(nowIso, nowIso, opts.id, opts.ownerUserId)
    .run();
  return res.meta.changes === 1;
}

export async function createSshServicePrincipal(
  db: D1DatabaseLike,
  opts: {
    id: string;
    name: string;
    ownerUserId: string;
    authType: "private_key_jwt" | "bearer_token";
    publicJwkJson: string | null;
    tokenHash: string | null;
    tokenPrefix: string | null;
    allowedPrincipals: string[];
    maxTtlSeconds: number;
    allowedCallerCidrs: string[];
    certSourceAddress: string | null;
    allowPty: boolean;
    allowPortForwarding: boolean;
    allowAgentForwarding: boolean;
    allowUserRc: boolean;
  },
): Promise<{ createdAt: string }> {
  const nowIso = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO ssh_service_principals (
         id, name, owner_user_id, auth_type, public_jwk_json, token_hash, token_prefix,
         allowed_principals_json, max_ttl_seconds, allowed_caller_cidrs_json, cert_source_address,
         allow_pty, allow_port_forwarding, allow_agent_forwarding, allow_user_rc,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      opts.id,
      opts.name,
      opts.ownerUserId,
      opts.authType,
      opts.publicJwkJson,
      opts.tokenHash,
      opts.tokenPrefix,
      JSON.stringify(opts.allowedPrincipals),
      opts.maxTtlSeconds,
      JSON.stringify(opts.allowedCallerCidrs),
      opts.certSourceAddress,
      opts.allowPty ? 1 : 0,
      opts.allowPortForwarding ? 1 : 0,
      opts.allowAgentForwarding ? 1 : 0,
      opts.allowUserRc ? 1 : 0,
      nowIso,
      nowIso,
    )
    .run();
  return { createdAt: nowIso };
}

export async function findSshServicePrincipalById(
  db: D1DatabaseLike,
  id: string,
): Promise<SshServicePrincipalDetailRow | null> {
  return db
    .prepare(
      `SELECT sp.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status
       FROM ssh_service_principals sp
       INNER JOIN users u ON u.id = sp.owner_user_id
       WHERE sp.id = ?
       LIMIT 1`,
    )
    .bind(id)
    .first<SshServicePrincipalDetailRow>();
}

export async function findSshServicePrincipalByName(
  db: D1DatabaseLike,
  name: string,
): Promise<SshServicePrincipalDetailRow | null> {
  return db
    .prepare(
      `SELECT sp.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status
       FROM ssh_service_principals sp
       INNER JOIN users u ON u.id = sp.owner_user_id
       WHERE sp.name = ?
       LIMIT 1`,
    )
    .bind(name)
    .first<SshServicePrincipalDetailRow>();
}

export async function findActiveSshServicePrincipalByTokenHash(
  db: D1DatabaseLike,
  tokenHash: string,
): Promise<SshServicePrincipalDetailRow | null> {
  return db
    .prepare(
      `SELECT sp.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status
       FROM ssh_service_principals sp
       INNER JOIN users u ON u.id = sp.owner_user_id
       WHERE sp.token_hash = ? AND sp.auth_type = 'bearer_token' AND sp.revoked_at IS NULL AND u.status = 'active'
       LIMIT 1`,
    )
    .bind(tokenHash)
    .first<SshServicePrincipalDetailRow>();
}

export async function listSshServicePrincipals(
  db: D1DatabaseLike,
  opts: { ownerUserId?: string } = {},
): Promise<SshServicePrincipalDetailRow[]> {
  if (opts.ownerUserId) {
    const res = await db
      .prepare(
        `SELECT sp.*,
                u.email AS owner_email,
                u.display_name AS owner_display_name,
                u.status AS owner_status
         FROM ssh_service_principals sp
         INNER JOIN users u ON u.id = sp.owner_user_id
         WHERE sp.owner_user_id = ?
         ORDER BY sp.created_at DESC`,
      )
      .bind(opts.ownerUserId)
      .all<SshServicePrincipalDetailRow>();
    return res.results;
  }
  const res = await db
    .prepare(
      `SELECT sp.*,
              u.email AS owner_email,
              u.display_name AS owner_display_name,
              u.status AS owner_status
       FROM ssh_service_principals sp
       INNER JOIN users u ON u.id = sp.owner_user_id
       ORDER BY sp.created_at DESC`,
    )
    .all<SshServicePrincipalDetailRow>();
  return res.results;
}

export async function revokeSshServicePrincipal(
  db: D1DatabaseLike,
  opts: { id: string; ownerUserId?: string },
): Promise<boolean> {
  const nowIso = new Date().toISOString();
  if (opts.ownerUserId) {
    const res = await db
      .prepare(
        `UPDATE ssh_service_principals
         SET revoked_at = ?, updated_at = ?
         WHERE id = ? AND owner_user_id = ? AND revoked_at IS NULL`,
      )
      .bind(nowIso, nowIso, opts.id, opts.ownerUserId)
      .run();
    return res.meta.changes === 1;
  }
  const res = await db
    .prepare(
      `UPDATE ssh_service_principals
       SET revoked_at = ?, updated_at = ?
       WHERE id = ? AND revoked_at IS NULL`,
    )
    .bind(nowIso, nowIso, opts.id)
    .run();
  return res.meta.changes === 1;
}

export async function touchSshServicePrincipalLastUsed(
  db: D1DatabaseLike,
  id: string,
  ipAddress: string | null,
): Promise<void> {
  await db
    .prepare("UPDATE ssh_service_principals SET last_used_at = ?, last_used_ip = ? WHERE id = ?")
    .bind(new Date().toISOString(), ipAddress ? ipAddress.slice(0, 64) : null, id)
    .run();
}
