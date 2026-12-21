import { Hono, type Context } from "hono";
import {
  base64UrlDecode,
  constantTimeEqual,
  decryptSecret,
  encryptSecret,
  generateOneTimeCode,
  generateRecoveryCodes,
  hashPassword,
  ipMatchesCidrs,
  isValidCidr,
  isValidNormalizedOneTimeCode,
  normalizeClientAssertionPublicJwk,
  normalizeOneTimeCode,
  normalizeRecoveryCode,
  parseCookies,
  randomId,
  randomToken,
  safeInternalRedirect,
  serializeCookie,
  sha256Base64Url,
  sha256Hex,
  verifyJwtClientAssertion,
  verifyPassword,
  type ClientAssertionJwk,
} from "./crypto.ts";
import {
  allocateSshCertAuditRow,
  assignUserToGroup,
  consumeOneTimeCode,
  consumePasswordResetToken,
  consumeRecoveryCode,
  countUnusedRecoveryCodes,
  createOneTimeCode,
  createPasswordResetToken,
  createSession,
  createSshAgent,
  createSshServicePrincipal,
  decideDeviceCode,
  deleteAllUserSessions,
  deleteOtherUserSessions,
  deleteSessionByHash,
  deleteSshAgentHard,
  deleteUserAccessTokens,
  deleteUserEnrollSessions,
  deleteUserSessionById,
  ensureGroup,
  findActiveSession,
  findActiveSshAgentByTokenHash,
  findActiveSshServicePrincipalByTokenHash,
  findCredentialById,
  findDeviceCodeByUserHash,
  findOidcClient,
  findOneTimeCodeByHash,
  findSshAgentDetailById,
  findSshCertBySerial,
  findSshServicePrincipalById,
  findSshServicePrincipalByName,
  findUserById,
  findUserByIdentifier,
  findValidInviteToken,
  findValidPasswordResetToken,
  getChallengeCoordinator,
  getCodeCoordinator,
  getIpCoordinator,
  getSshLinkCoordinator,
  getSshSessionCoordinator,
  getUserCoordinator,
  getUserGroups,
  getUserGroupsWithDetails,
  hasAnyActiveSshAgents,
  listActiveUserSessions,
  listGroupSharedSshAgentsForUser,
  listOneTimeCodesAdmin,
  listPasswordResetTokensAdmin,
  listRevokedSshSerials,
  listSshCertAudits,
  listSshServicePrincipals,
  listUserCredentials,
  listUserOneTimeCodes,
  listUserOwnedSshAgents,
  markInviteTokenUsed,
  normalizeAllowedUsersInput,
  parseAllowedUsersCsv,
  parseJsonStringArray,
  replaceRecoveryCodes,
  revokeAllPendingPasswordResetTokens,
  revokeOneTimeCode,
  revokeOtherPasswordResetTokens,
  revokePasswordResetTokenById,
  revokeSshCertBySerial,
  revokeSshServicePrincipal,
  revokeUserSshAgent,
  touchSshAgentLastSeen,
  touchSshServicePrincipalLastUsed,
  updateSshCertKeyId,
  updateTotpLastStepIfGreater,
  updateUserSshAgent,
  userBelongsToGroupId,
  writeAuditLog,
} from "./db.ts";
import {
  SUPPORTED_OIDC_SCOPES,
  buildJwksDocument,
  buildOpenIdConfiguration,
  handleDeviceAuthorization,
  handleTokenExchange,
  handleUserInfo,
  issueAuthorizationCode,
  resolveBearerAccessToken,
  validateAuthorizeRequest,
} from "./oidc.ts";
import {
  SSH_AGENT_CERT_TTL_SECONDS,
  SSH_AGENT_SESSION_TTL_SECONDS,
  buildCertKeyId,
  buildLinkedAgentPrincipal,
  buildOpenSshKrl,
  clampSshCertTtl,
  computeOpenSshFingerprint,
  formatOpenSshEd25519Pubkey,
  generateDeviceUserCode,
  generateSshAgentId,
  hasMfaAmr,
  importEd25519CaKeys,
  isFreshMfaSession,
  normalizeUserCode,
  parseAndVerifyOpenSshEd25519UserCert,
  parseOpenSshEd25519Pubkey,
  resolveAuthorizedPrincipals,
  resolveCertExchangePrincipals,
  resolveTargetUserPrincipals,
  signOpenSshEd25519UserCert,
} from "./ssh-ca.ts";
import {
  base32Decode,
  base32Encode,
  buildOtpauthUri,
  generateTotpSecret,
  verifyTotpCode,
} from "./totp.ts";
import {
  AUTH_CLIENT_JS,
  AUTH_STYLES_CSS,
  renderDevicePage,
  renderEnrollPage,
  renderErrorPage,
  renderHomePage,
  renderLoginPage,
  renderLogoutPage,
  renderQrSvg,
  renderResetPasswordPage,
  renderSshApprovePage,
  renderSshLinkPage,
  type ActiveSessionSummary,
  type CredentialSummary,
  type GroupSummary,
  type OtcSummary,
  type SshAgentSummary,
} from "./ui.ts";
import type {
  Env,
  GroupRow,
  OneTimeCodeWithSessionRow,
  PasswordResetTokenWithUserRow,
  SessionRow,
  SshAgentDetailRow,
  SshAgentRow,
  SshServicePrincipalDetailRow,
  UserRow,
} from "./types.ts";
import {
  createCredentialRegistrationOptions,
  createPasskeyAuthOptions,
  createU2fAuthOptions,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
  type CredentialKind,
} from "./webauthn.ts";

export { AuthCoordinator } from "./do-limiter.ts";

const COOKIE_SSO = "__Host-sso_sess";
const COOKIE_ENROLL = "__Host-enroll_sess";
const COOKIE_PW_RESET = "__Host-pw_reset";
const COOKIE_CSRF = "__Host-csrf";
const SSO_TTL_SECONDS = 86_400;
const ENROLL_TTL_SECONDS = 3_600;
const PW_RESET_MIN_TTL_MINUTES = 1;
const PW_RESET_DEFAULT_TTL_MINUTES = 60;
const PW_RESET_MAX_TTL_MINUTES = 1440;
const PW_RESET_COOKIE_MAX_AGE_SECONDS = 3600;
const CHALLENGE_TTL_MS = 300_000;
const STEPUP_TTL_MS = 300_000;
const TOTP_PENDING_TTL_MS = 600_000;
const MAX_REQUEST_BODY_BYTES = 65_536;
const ACCESS_TEAM_DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SUPPORTED_SCOPE_SET = new Set<string>(SUPPORTED_OIDC_SCOPES);

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request body too large.");
    this.name = "PayloadTooLargeError";
  }
}

let dummyPasswordHashPromise: Promise<string> | null = null;
function getDummyPasswordHash(): Promise<string> {
  if (!dummyPasswordHashPromise) {
    dummyPasswordHashPromise = hashPassword("dummy-password-for-timing-equalization");
  }
  return dummyPasswordHashPromise;
}

function getAccessTeamDomain(env: Env): string | null {
  const raw = env.ACCESS_TEAM_DOMAIN?.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "") ?? "";
  if (!raw || !ACCESS_TEAM_DOMAIN_RE.test(raw)) return null;
  return raw.toLowerCase();
}

function getAccessLogoutUrl(env: Env): string | null {
  const domain = getAccessTeamDomain(env);
  return domain ? `https://${domain}/cdn-cgi/access/logout` : null;
}

function buildCspHeader(env: Env): string {
  const domain = getAccessTeamDomain(env);
  const formAction = domain ? `'self' https://${domain}` : "'self'";
  return `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action ${formAction}`;
}
const OTC_MIN_CODE_TTL_SECONDS = 60;
const OTC_DEFAULT_CODE_TTL_SECONDS = 300;
const OTC_MAX_CODE_TTL_SECONDS = 3600;
const OTC_MIN_SESSION_TTL_SECONDS = 300;
const OTC_DEFAULT_SESSION_TTL_SECONDS = 3600;
const OTC_MAX_SESSION_TTL_SECONDS = 43_200;

function isUntrustedOtcSession(session: SessionRow): boolean {
  return parseJsonStringArray(session.amr_json).includes("otc");
}

function isTrustedSsoSession(session: SessionRow): boolean {
  return session.purpose === "sso" && !isUntrustedOtcSession(session);
}

function clampOtcCodeTtl(raw: unknown): number {
  const num = Number(raw);
  if (!Number.isFinite(num)) return OTC_DEFAULT_CODE_TTL_SECONDS;
  return Math.min(Math.max(Math.floor(num), OTC_MIN_CODE_TTL_SECONDS), OTC_MAX_CODE_TTL_SECONDS);
}

function clampOtcSessionTtl(raw: unknown): number {
  const num = Number(raw);
  if (!Number.isFinite(num)) return OTC_DEFAULT_SESSION_TTL_SECONDS;
  return Math.min(
    Math.max(Math.floor(num), OTC_MIN_SESSION_TTL_SECONDS),
    OTC_MAX_SESSION_TTL_SECONDS,
  );
}

function clampPasswordResetTtlMinutes(raw: unknown): number {
  const num = Number(raw);
  if (!Number.isFinite(num)) return PW_RESET_DEFAULT_TTL_MINUTES;
  return Math.min(
    Math.max(Math.floor(num), PW_RESET_MIN_TTL_MINUTES),
    PW_RESET_MAX_TTL_MINUTES,
  );
}

function toPasswordResetSummaries(rows: PasswordResetTokenWithUserRow[]) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  return rows.map((row) => {
    let status: "revoked" | "used" | "expired" | "pending";
    if (row.revoked_at) {
      status = "revoked";
    } else if (row.used_at) {
      status = "used";
    } else if (row.expires_at <= nowSeconds) {
      status = "expired";
    } else {
      status = "pending";
    }
    return {
      id: row.id,
      userId: row.user_id,
      email: row.user_email,
      status,
      createdBy: row.created_by,
      createdByIp: row.created_by_ip,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
      usedByIp: row.used_by_ip,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
    };
  });
}

function toOtcSummaries(rows: OneTimeCodeWithSessionRow[]): OtcSummary[] {
  const nowSeconds = Math.floor(Date.now() / 1000);
  return rows.map((row) => {
    const hasActiveSession = Boolean(row.active_session_expires_at && row.active_session_expires_at > nowSeconds);
    let status: OtcSummary["status"];
    if (row.revoked_at) {
      status = "revoked";
    } else if (row.used_at) {
      status = hasActiveSession ? "active_session" : "used";
    } else if (row.expires_at <= nowSeconds) {
      status = "expired";
    } else {
      status = "pending";
    }
    return {
      id: row.id,
      codePrefix: row.code_prefix,
      label: row.label,
      status,
      codeTtlSeconds: row.code_ttl_seconds,
      sessionTtlSeconds: row.session_ttl_seconds,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
      usedByIp: row.used_by_ip,
      revokedAt: row.revoked_at,
      activeSessionExpiresAt: hasActiveSession ? row.active_session_expires_at : null,
      createdAt: row.created_at,
    };
  });
}

function toActiveSessionSummaries(rows: SessionRow[], currentSessionId: string): ActiveSessionSummary[] {
  return rows.map((row) => ({
    id: row.id,
    isCurrent: row.id === currentSessionId,
    isUntrusted: isUntrustedOtcSession(row),
    amr: parseJsonStringArray(row.amr_json),
    ipAddress: row.ip_address,
    userAgent: row.user_agent,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  }));
}

function toGroupSummaries(rows: GroupRow[]): GroupSummary[] {
  return rows.map((row) => ({ id: row.id, name: row.name }));
}

function toSshAgentSummary(row: SshAgentDetailRow): SshAgentSummary {
  return {
    id: row.id,
    tokenPrefix: row.token_prefix,
    hostname: row.hostname,
    name: row.name,
    allowedUsers: parseAllowedUsersCsv(row.allowed_users_csv),
    allowedGroupId: row.allowed_group_id,
    allowedGroupName: row.allowed_group_name,
    allowGroupRoot: row.allow_group_root === 1,
    ownerEmail: row.owner_email,
    ownerDisplayName: row.owner_display_name,
    ownerStillInGroup: row.owner_still_in_group === 1,
    lastSeenAt: row.last_seen_at,
    lastSeenIp: row.last_seen_ip,
    createdAt: row.created_at,
  };
}

type AuthenticatedSshAgent =
  | { mode: "linked"; agent: SshAgentRow }
  | { mode: "global" };

const agentAuthByRequest = new WeakMap<Request, AuthenticatedSshAgent>();

async function authorizeUserForLinkedAgent(
  db: Env["DB"],
  userId: string,
  agentId: string,
): Promise<
  | { ok: true; agent: SshAgentDetailRow; accessGrantLabel: string; isOwner: boolean }
  | { ok: false; status: 403 | 404; error: string; agent?: SshAgentDetailRow }
> {
  const agent = await findSshAgentDetailById(db, agentId);
  if (!agent || agent.revoked_at || agent.owner_status !== "active") {
    return {
      ok: false,
      status: 404,
      error: "This SSH agent has been revoked or is no longer active.",
    };
  }
  if (agent.owner_user_id === userId) {
    return { ok: true, agent, accessGrantLabel: "Owner", isOwner: true };
  }
  if (agent.allowed_group_id && agent.owner_still_in_group === 1) {
    const grp = await userBelongsToGroupId(db, userId, agent.allowed_group_id);
    if (grp) {
      return {
        ok: true,
        agent,
        accessGrantLabel: `Group: ${agent.allowed_group_name ?? grp.name}`,
        isOwner: false,
      };
    }
  }
  return {
    ok: false,
    status: 403,
    error: "You do not have permission to approve logins for this SSH agent.",
    agent,
  };
}

type AppContext = Context<{ Bindings: Env }>;

const app = new Hono<{ Bindings: Env }>();

function getClientIp(c: AppContext): string {
  return (
    c.req.header("cf-connecting-ip") ??
    c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
    "0.0.0.0"
  );
}

function getExpectedOrigin(env: Env): string {
  return env.ISSUER_URL.replace(/\/+$/g, "");
}

function ensureCsrfCookie(c: AppContext): string {
  const cookies = parseCookies(c.req.header("cookie"));
  const existing = cookies[COOKIE_CSRF];
  if (existing && /^[A-Za-z0-9\-_]{32,}$/.test(existing)) {
    return existing;
  }
  const fresh = randomToken(32);
  c.header(
    "Set-Cookie",
    serializeCookie(COOKIE_CSRF, fresh, {
      maxAge: SSO_TTL_SECONDS,
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
    }),
    { append: true },
  );
  return fresh;
}

function setSessionCookie(c: AppContext, name: string, rawToken: string, maxAge: number): void {
  c.header(
    "Set-Cookie",
    serializeCookie(name, rawToken, {
      maxAge,
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
    }),
    { append: true },
  );
}

function clearCookie(c: AppContext, name: string): void {
  c.header(
    "Set-Cookie",
    serializeCookie(name, "", {
      maxAge: 0,
      httpOnly: true,
      secure: true,
      sameSite: "Lax",
      path: "/",
    }),
    { append: true },
  );
}

function htmlResponse(c: AppContext, status: number, html: string): Response {
  c.header("Content-Security-Policy", buildCspHeader(c.env));
  c.header("Cache-Control", "no-store");
  return c.html(html, status as 200);
}

function errorHtml(c: AppContext, status: number, title: string, message: string): Response {
  return htmlResponse(c, status, renderErrorPage({ status, title, message }));
}

function sanitizeOptionalReturnTo(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed, "https://auth.example.org");
    if (parsed.origin !== "https://auth.example.org") return undefined;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return undefined;
  }
}

function buildPostAuthRedirect(authorizeQuery: unknown, returnTo?: unknown): string {
  if (typeof authorizeQuery === "string") {
    const cleaned = authorizeQuery.trim().replace(/^\?+/, "");
    if (cleaned) {
      const params = new URLSearchParams(cleaned);
      if (params.get("client_id") && params.get("redirect_uri")) {
        return `/oauth2/authorize?${cleaned}`;
      }
    }
  }
  const safeReturn = sanitizeOptionalReturnTo(returnTo);
  if (safeReturn) return safeInternalRedirect(safeReturn);
  return "/account";
}

function parseRequestedPrincipals(input: unknown): string[] | undefined {
  if (Array.isArray(input)) {
    return input.filter((p): p is string => typeof p === "string").map((p) => p.trim()).filter(Boolean);
  }
  if (typeof input === "string" && input.trim().length > 0) {
    return input.split(",").map((p) => p.trim()).filter(Boolean);
  }
  return undefined;
}

function formatDeviceUserCode(raw: string): string {
  const norm = normalizeUserCode(raw);
  if (norm.length === 8) return `${norm.slice(0, 4)}-${norm.slice(4, 8)}`;
  return norm;
}

function decodeBase64Raw(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64.replace(/\s+/g, ""));
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function issueSignedSshCertificate(
  c: AppContext,
  opts: {
    user: UserRow;
    groups: string[];
    amr: string[];
    authTime: number;
    issuedVia:
      | "device-cli"
      | "portal"
      | "admin-api"
      | "router-agent"
      | "linked-agent"
      | "service-principal"
      | "agent-cert-exchange";
    publicKey: string;
    requestedPrincipals?: string[];
    agentScopedPrincipals?: string[];
    explicitPrincipals?: string[];
    agentId?: string;
    servicePrincipalId?: string | null;
    serviceName?: string;
    parentSerial?: number;
    runLabel?: string;
    ttlSeconds?: number;
    maxValidBefore?: number;
    allowPty?: boolean;
    allowUserRc?: boolean;
    allowAgentForwarding?: boolean;
    allowPortForwarding?: boolean;
    allowX11Forwarding?: boolean;
    enforceFreshMfaForAdmin: boolean;
    routerName?: string;
    sshClientIp?: string;
    sourceAddressCidr?: string;
  },
): Promise<{ status: number; body: Record<string, unknown> }> {
  if (opts.amr.includes("otc")) {
    return {
      status: 403,
      body: { error: "One-time code sessions cannot mint SSH certificates." },
    };
  }
  let userPubkeyRaw: Uint8Array<ArrayBuffer>;
  try {
    userPubkeyRaw = parseOpenSshEd25519Pubkey(opts.publicKey);
  } catch (err) {
    return {
      status: 400,
      body: { error: err instanceof Error ? err.message : "Invalid ssh-ed25519 public key." },
    };
  }

  let principals: string[];
  let isAdminGrant: boolean;
  let hasExplicitPrincipals = false;
  if (opts.explicitPrincipals && opts.explicitPrincipals.length > 0) {
    principals = opts.explicitPrincipals;
    isAdminGrant = false;
    hasExplicitPrincipals = true;
  } else if (opts.agentScopedPrincipals && opts.agentScopedPrincipals.length > 0) {
    principals = opts.agentScopedPrincipals;
    isAdminGrant = false;
  } else {
    const authz = resolveAuthorizedPrincipals(
      opts.groups,
      opts.user.username,
      opts.requestedPrincipals,
    );
    if (!authz.ok) {
      return { status: 403, body: { error: authz.error } };
    }
    principals = authz.principals;
    isAdminGrant = authz.isAdminGrant;
  }

  if (opts.enforceFreshMfaForAdmin && isAdminGrant && !isFreshMfaSession(opts.authTime, opts.amr)) {
    return {
      status: 403,
      body: {
        error: "Fresh MFA authentication (within 1 hour) is required for admin SSH certificates.",
        reauthUrl: "/login?return_to=%2Faccount",
      },
    };
  }

  const ttl = clampSshCertTtl(opts.ttlSeconds);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const validAfter = nowSeconds - 60;
  let validBefore = nowSeconds + ttl;
  if (opts.maxValidBefore !== undefined) {
    validBefore = Math.min(validBefore, Math.floor(opts.maxValidBefore));
    if (validBefore <= nowSeconds) {
      return { status: 403, body: { error: "Parent SSH certificate has expired." } };
    }
  }
  const fingerprint = await computeOpenSshFingerprint(userPubkeyRaw);

  const serial = await allocateSshCertAuditRow(c.env.DB, {
    userId: opts.user.id,
    principals,
    pubkeyFingerprint: fingerprint,
    amr: opts.amr,
    issuedVia: opts.issuedVia,
    servicePrincipalId: opts.servicePrincipalId ?? null,
    ipAddress: getClientIp(c),
    validAfter,
    validBefore,
  });

  const keyId = buildCertKeyId({
    email: opts.user.email,
    amr: opts.amr,
    issuedVia: opts.issuedVia,
    serial,
    routerName: opts.routerName,
    agentId: opts.agentId,
    clientIp: opts.sshClientIp,
    serviceName: opts.serviceName,
    parentSerial: opts.parentSerial,
    runLabel: opts.runLabel,
  });
  await updateSshCertKeyId(c.env.DB, serial, keyId);

  const allowAgentForwarding = hasExplicitPrincipals
    ? Boolean(opts.allowAgentForwarding)
    : (opts.allowAgentForwarding ?? isAdminGrant);
  const allowPortForwarding = hasExplicitPrincipals
    ? Boolean(opts.allowPortForwarding)
    : (opts.allowPortForwarding ?? isAdminGrant);

  let signed;
  try {
    const { privateKey, caPubkeyRaw } = await importEd25519CaKeys(
      c.env.SSH_CA_ED25519_PKCS8_B64,
      c.env.SSH_CA_ED25519_PUB_RAW_B64,
    );
    signed = await signOpenSshEd25519UserCert({
      userPubkeyRaw,
      caPrivateKey: privateKey,
      caPubkeyRaw,
      serial: BigInt(serial),
      keyId,
      principals,
      ttlSeconds: ttl,
      maxValidBefore: opts.maxValidBefore,
      clockSkewSeconds: 60,
      sourceAddressCidr: opts.sourceAddressCidr,
      allowPty: opts.allowPty ?? true,
      allowUserRc: opts.allowUserRc ?? true,
      allowAgentForwarding,
      allowPortForwarding,
      allowX11Forwarding: opts.allowX11Forwarding ?? false,
      nowSeconds,
    });
  } catch (err) {
    await revokeSshCertBySerial(c.env.DB, serial, "signing_failed");
    console.error("SSH cert signing error:", err instanceof Error ? err.message : "unknown");
    return { status: 500, body: { error: "Failed to sign SSH certificate." } };
  }

  await writeAuditLog(c.env.DB, {
    eventType: "ssh.cert_issued",
    userId: opts.user.id,
    actor:
      opts.issuedVia === "admin-api"
        ? "admin-api"
        : opts.serviceName
          ? `svc:${opts.serviceName}`
          : opts.user.email,
    ipAddress: getClientIp(c),
    metadata: {
      serial,
      principals,
      fingerprint,
      issuedVia: opts.issuedVia,
      validBefore: signed.validBefore,
      ...(opts.servicePrincipalId ? { servicePrincipalId: opts.servicePrincipalId } : {}),
      ...(opts.serviceName ? { serviceName: opts.serviceName } : {}),
      ...(opts.parentSerial ? { parentSerial: opts.parentSerial } : {}),
      ...(opts.runLabel ? { runLabel: opts.runLabel } : {}),
      ...(opts.agentId ? { agentId: opts.agentId } : {}),
      ...(opts.routerName ? { routerName: opts.routerName } : {}),
      ...(opts.sshClientIp ? { sshClientIp: opts.sshClientIp } : {}),
    },
  });

  return {
    status: 200,
    body: {
      serial,
      certificate: signed.certificate,
      keyId: signed.keyId,
      principals: signed.principals,
      fingerprint: signed.fingerprint,
      validAfter: signed.validAfter,
      validBefore: signed.validBefore,
      expiresAt: new Date(signed.validBefore * 1000).toISOString(),
    },
  };
}

function toCredentialSummaries(
  rows: Array<{
    id: string;
    kind: "passkey" | "u2f";
    name: string;
    created_at: string;
    last_used_at: string | null;
  }>,
): CredentialSummary[] {
  return rows.map((row) => ({
    id: row.id,
    kind: row.kind,
    name: row.name,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
  }));
}

async function getSessionFromCookie(
  c: AppContext,
  cookieName: string,
  purpose: "sso" | "enroll",
): Promise<SessionRow | null> {
  const cookies = parseCookies(c.req.header("cookie"));
  const raw = cookies[cookieName];
  if (!raw || raw.length < 20) return null;
  const tokenHash = await sha256Hex(raw);
  return findActiveSession(c.env.DB, tokenHash, purpose);
}

async function getAccountSession(
  c: AppContext,
): Promise<{ session: SessionRow; user: UserRow; kind: "sso" | "enroll" } | null> {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (ssoSession && isTrustedSsoSession(ssoSession)) {
    const user = await findUserById(c.env.DB, ssoSession.user_id);
    if (user && user.status === "active") return { session: ssoSession, user, kind: "sso" };
  }
  const enrollSession = await getSessionFromCookie(c, COOKIE_ENROLL, "enroll");
  if (enrollSession) {
    const user = await findUserById(c.env.DB, enrollSession.user_id);
    if (user && user.status === "active") return { session: enrollSession, user, kind: "enroll" };
  }
  return null;
}

async function requireTrustedSsoSession(
  c: AppContext,
): Promise<{ session: SessionRow; user: UserRow } | null> {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession || !isTrustedSsoSession(ssoSession)) return null;
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") return null;
  return { session: ssoSession, user };
}

function requireFreshMfaForAccountAction(
  c: AppContext,
  session: SessionRow,
  purpose: "sso" | "enroll",
): Response | null {
  if (purpose === "enroll") return null;
  const amr = parseJsonStringArray(session.amr_json);
  if (amr.includes("otc") || !isFreshMfaSession(session.auth_time, amr)) {
    return c.json(
      {
        error: "Please re-authenticate with MFA before changing account security settings.",
        reauthRequired: true,
        reauthUrl: "/login?return_to=%2Faccount",
      },
      403,
    );
  }
  return null;
}

async function issueSsoSession(
  c: AppContext,
  user: UserRow,
  amr: string[],
): Promise<void> {
  const rawToken = randomToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const nowSeconds = Math.floor(Date.now() / 1000);
  await createSession(c.env.DB, {
    tokenHash,
    userId: user.id,
    purpose: "sso",
    amr,
    authTime: nowSeconds,
    expiresAt: nowSeconds + SSO_TTL_SECONDS,
    ipAddress: getClientIp(c),
    userAgent: c.req.header("user-agent") ?? null,
  });
  await deleteUserEnrollSessions(c.env.DB, user.id);
  clearCookie(c, COOKIE_ENROLL);
  setSessionCookie(c, COOKIE_SSO, rawToken, SSO_TTL_SECONDS);
}

async function verifyCsrfRequest(c: AppContext, formToken?: string): Promise<boolean> {
  const cookies = parseCookies(c.req.header("cookie"));
  const cookieToken = cookies[COOKIE_CSRF];
  const submitted = c.req.header("x-csrf-token") ?? formToken ?? "";
  if (!cookieToken || !submitted) return false;
  return constantTimeEqual(submitted, cookieToken);
}

async function requireAdminBearer(c: AppContext): Promise<boolean> {
  const auth = c.req.header("authorization") ?? "";
  const match = /^Bearer\s+(\S+)\s*$/i.exec(auth);
  if (!match || !match[1]) return false;
  const candidateHash = await sha256Hex(match[1]);
  return constantTimeEqual(candidateHash, c.env.ADMIN_API_TOKEN_HASH);
}

async function authenticateSshAgent(
  c: AppContext,
): Promise<
  | { status: "ok"; auth: AuthenticatedSshAgent }
  | { status: "unconfigured" | "unauthorized" }
> {
  const auth = c.req.header("authorization") ?? "";
  const match = /^Bearer\s+(\S+)\s*$/i.exec(auth);
  if (!match || !match[1]) {
    if (!c.env.SSH_AGENT_TOKEN_HASH && !(await hasAnyActiveSshAgents(c.env.DB))) {
      return { status: "unconfigured" };
    }
    return { status: "unauthorized" };
  }
  const candidateHash = await sha256Hex(match[1]);
  const linkedAgent = await findActiveSshAgentByTokenHash(c.env.DB, candidateHash);
  if (linkedAgent) {
    return { status: "ok", auth: { mode: "linked", agent: linkedAgent } };
  }
  const expectedHash = c.env.SSH_AGENT_TOKEN_HASH;
  if (expectedHash && (await constantTimeEqual(candidateHash, expectedHash))) {
    return { status: "ok", auth: { mode: "global" } };
  }
  if (!expectedHash && !(await hasAnyActiveSshAgents(c.env.DB))) {
    return { status: "unconfigured" };
  }
  return { status: "unauthorized" };
}

async function readBoundedText(
  c: AppContext,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<{ ok: true; text: string } | { ok: false; status: 413 }> {
  const clHeader = c.req.header("content-length");
  if (clHeader !== undefined) {
    const parsedLen = Number(clHeader);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, status: 413 };
    }
  }
  const stream = c.req.raw.body;
  if (!stream) {
    return { ok: true, text: "" };
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413 };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

async function readJsonBody<T>(c: AppContext, maxBytes = MAX_REQUEST_BODY_BYTES): Promise<T | null> {
  const res = await readBoundedText(c, maxBytes);
  if (!res.ok) {
    throw new PayloadTooLargeError();
  }
  if (!res.text) return null;
  try {
    return JSON.parse(res.text) as T;
  } catch {
    return null;
  }
}

async function verifyTotpOrRecovery(
  env: Env,
  user: UserRow,
  rawCode: string,
): Promise<{ ok: boolean; amrFactor?: "otp" | "rc" }> {
  const trimmed = rawCode.trim();
  if (/^\d{6}$/.test(trimmed.replace(/\s+/g, ""))) {
    if (user.totp_enabled !== 1 || !user.totp_secret_enc) {
      return { ok: false };
    }
    let secretBase32: string;
    try {
      secretBase32 = await decryptSecret(user.totp_secret_enc, env.SSO_ENCRYPTION_KEY);
    } catch {
      return { ok: false };
    }
    const secretBytes = base32Decode(secretBase32);
    const verifyRes = await verifyTotpCode(secretBytes, trimmed, Date.now(), 1, 30, 6);
    if (!verifyRes.valid || verifyRes.matchedStep === null) {
      return { ok: false };
    }
    const userCoord = getUserCoordinator(env, user.id);
    const doOk = await userCoord.checkAndRecordTotpStep(user.id, verifyRes.matchedStep);
    if (!doOk) {
      return { ok: false };
    }
    const dbOk = await updateTotpLastStepIfGreater(env.DB, user.id, verifyRes.matchedStep);
    if (!dbOk) {
      return { ok: false };
    }
    return { ok: true, amrFactor: "otp" };
  }

  const normalizedRc = normalizeRecoveryCode(trimmed);
  if (normalizedRc.length >= 8) {
    const rcHash = await sha256Hex(normalizedRc);
    const consumed = await consumeRecoveryCode(env.DB, user.id, rcHash);
    if (consumed) {
      return { ok: true, amrFactor: "rc" };
    }
  }
  return { ok: false };
}

// Global security headers middleware
app.use("*", async (c, next) => {
  await next();
  c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  c.header("X-Content-Type-Options", "nosniff");
  if (!c.res.headers.has("Referrer-Policy")) {
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  }
});

// CSRF protection on all state-changing browser auth/account endpoints
app.use("/api/auth/*", async (c, next) => {
  if (c.req.method === "POST" && !(await verifyCsrfRequest(c))) {
    return c.json({ error: "Invalid or missing CSRF token." }, 403);
  }
  await next();
});

app.use("/api/account/*", async (c, next) => {
  if (c.req.method === "POST" && !(await verifyCsrfRequest(c))) {
    return c.json({ error: "Invalid or missing CSRF token." }, 403);
  }
  await next();
});

app.use("/api/device/*", async (c, next) => {
  if (c.req.method === "POST" && !(await verifyCsrfRequest(c))) {
    return c.json({ error: "Invalid or missing CSRF token." }, 403);
  }
  await next();
});

app.use("/api/ssh/web/*", async (c, next) => {
  if (c.req.method === "POST" && !(await verifyCsrfRequest(c))) {
    return c.json({ error: "Invalid or missing CSRF token." }, 403);
  }
  await next();
});

app.use("/api/ssh/agent/*", async (c, next) => {
  if (c.req.path.startsWith("/api/ssh/agent/link/")) {
    await next();
    return;
  }
  const result = await authenticateSshAgent(c);
  if (result.status === "unconfigured") {
    return c.json({ error: "SSH agent endpoint is not configured." }, 503);
  }
  if (result.status !== "ok") {
    return c.json({ error: "Unauthorized" }, 401);
  }
  agentAuthByRequest.set(c.req.raw, result.auth);
  await next();
});

// Admin API auth middleware
app.use("/api/admin/*", async (c, next) => {
  if (!(await requireAdminBearer(c))) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  await next();
});

// Static UI assets (strict CSP script-src 'self' / style-src 'self')
app.get("/static/auth.css", (c) => {
  return new Response(AUTH_STYLES_CSS, {
    status: 200,
    headers: {
      "Content-Type": "text/css; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
});

app.get("/static/auth.js", (c) => {
  return new Response(AUTH_CLIENT_JS, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
});

// OIDC 1.0 discovery & JWKS
app.get("/.well-known/openid-configuration", (c) => {
  return c.json(buildOpenIdConfiguration(c.env.ISSUER_URL), 200, {
    "Cache-Control": "public, max-age=300",
  });
});

app.get("/.well-known/jwks.json", (c) => {
  return c.json(buildJwksDocument(c.env.OIDC_SIGNING_PUBLIC_JWK), 200, {
    "Cache-Control": "public, max-age=300",
  });
});

// OIDC Authorization Endpoint
app.get("/oauth2/authorize", async (c) => {
  const url = new URL(c.req.url);
  const validation = await validateAuthorizeRequest(c.env, url.searchParams);
  if (!validation.ok) {
    if (validation.safeRedirectUrl) {
      return c.redirect(validation.safeRedirectUrl, 302);
    }
    return errorHtml(c, validation.status, "Authorization Error", validation.description);
  }

  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const activeUser = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const hasValidSso = Boolean(ssoSession && activeUser && activeUser.status === "active");

  if (!hasValidSso || validation.prompt === "login") {
    if (validation.prompt === "none") {
      const errUrl = new URL(validation.redirectUri);
      errUrl.searchParams.set("error", "login_required");
      if (validation.state !== null) errUrl.searchParams.set("state", validation.state);
      return c.redirect(errUrl.toString(), 302);
    }
    const csrfToken = ensureCsrfCookie(c);
    return htmlResponse(
      c,
      200,
      renderLoginPage({
        authorizeQuery: url.search.replace(/^\?/, ""),
        clientName: validation.clientName,
        csrfToken,
        rpId: c.env.RP_ID,
      }),
    );
  }

  const redirectTo = await issueAuthorizationCode(c.env, validation, ssoSession as SessionRow);
  c.header("Cache-Control", "no-store");
  return c.redirect(redirectTo, 302);
});

// OIDC Token Endpoint
app.post("/oauth2/token", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("oauth2:token", 60, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "slow_down", error_description: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const bodyRes = await readBoundedText(c);
  if (!bodyRes.ok) {
    return c.json({ error: "invalid_request", error_description: "Request body too large." }, 413);
  }
  const form = new URLSearchParams(bodyRes.text);
  const res = await handleTokenExchange(
    c.env,
    c.req.header("authorization") ?? null,
    form,
    ip,
  );
  return c.json(res.body, res.status as 200, res.headers);
});

// OIDC UserInfo Endpoint (GET and POST per OIDC Core §5.3.1)
app.get("/oauth2/userinfo", async (c) => {
  const res = await handleUserInfo(c.env, c.req.header("authorization") ?? null);
  return c.json(res.body, res.status as 200, res.headers);
});

app.post("/oauth2/userinfo", async (c) => {
  let authHeader = c.req.header("authorization") ?? null;
  if (!authHeader) {
    const bodyRes = await readBoundedText(c);
    if (!bodyRes.ok) {
      return c.json({ error: "invalid_request", error_description: "Request body too large." }, 413);
    }
    const form = new URLSearchParams(bodyRes.text);
    const formToken = form.get("access_token");
    if (formToken) authHeader = `Bearer ${formToken}`;
  }
  const res = await handleUserInfo(c.env, authHeader);
  return c.json(res.body, res.status as 200, res.headers);
});

// Browser HTML pages
app.get("/", async (c) => {
  const csrfToken = ensureCsrfCookie(c);
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  let user: {
    email: string;
    displayName: string;
    groups: string[];
    isUntrusted?: boolean;
    expiresAt?: number;
  } | null = null;
  if (ssoSession) {
    const row = await findUserById(c.env.DB, ssoSession.user_id);
    if (row && row.status === "active") {
      user = {
        email: row.email,
        displayName: row.display_name,
        groups: await getUserGroups(c.env.DB, row.id),
        isUntrusted: isUntrustedOtcSession(ssoSession),
        expiresAt: ssoSession.expires_at,
      };
    }
  }
  return htmlResponse(
    c,
    200,
    renderHomePage({
      user,
      csrfToken,
      accessLogoutUrl: getAccessLogoutUrl(c.env) ?? undefined,
    }),
  );
});

// OIDC Device Authorization Endpoint (RFC 8628)
app.post("/oauth2/device_authorization", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("device_authz", 20, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "slow_down", error_description: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const bodyRes = await readBoundedText(c);
  if (!bodyRes.ok) {
    return c.json({ error: "invalid_request", error_description: "Request body too large." }, 413);
  }
  const form = new URLSearchParams(bodyRes.text);
  const res = await handleDeviceAuthorization(c.env, form, ip);
  return c.json(res.body, res.status as 200, res.headers);
});

app.get("/device", async (c) => {
  const rawCode = c.req.query("code")?.trim() ?? "";
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  const freshMfa = Boolean(
    ssoSession &&
      isTrustedSsoSession(ssoSession) &&
      user &&
      user.status === "active" &&
      isFreshMfaSession(ssoSession.auth_time, amr),
  );
  if (!freshMfa || !user) {
    const returnTarget = rawCode
      ? `/device?code=${encodeURIComponent(rawCode)}`
      : "/device";
    return c.redirect(`/login?return_to=${encodeURIComponent(returnTarget)}`, 302);
  }

  const csrfToken = ensureCsrfCookie(c);
  const groups = await getUserGroups(c.env.DB, user.id);

  if (!rawCode) {
    return htmlResponse(
      c,
      200,
      renderDevicePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
      }),
    );
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("device_lookup", 5, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("device_lookup", 5, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return htmlResponse(
      c,
      429,
      renderDevicePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "Too many device code lookups. Please wait 10 minutes before trying again.",
      }),
    );
  }

  const normCode = normalizeUserCode(rawCode);
  const row = await findDeviceCodeByUserHash(c.env.DB, await sha256Hex(normCode));
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (!row || row.expires_at <= nowSeconds || row.status !== "pending") {
    return htmlResponse(
      c,
      400,
      renderDevicePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "Device code is invalid, expired, or has already been used.",
      }),
    );
  }

  const client = await findOidcClient(c.env.DB, row.client_id);
  return htmlResponse(
    c,
    200,
    renderDevicePage({
      userEmail: user.email,
      displayName: user.display_name,
      groups,
      csrfToken,
      userCode: formatDeviceUserCode(rawCode),
      clientName: client?.name ?? row.client_id,
      scope: row.scope,
    }),
  );
});

app.get("/login", async (c) => {
  const csrfToken = ensureCsrfCookie(c);
  const url = new URL(c.req.url);
  const returnTo = sanitizeOptionalReturnTo(c.req.query("return_to"));
  const params = new URLSearchParams(url.search);
  params.delete("return_to");
  const authorizeQuery = params.toString();
  return htmlResponse(
    c,
    200,
    renderLoginPage({
      authorizeQuery,
      returnTo,
      csrfToken,
      rpId: c.env.RP_ID,
    }),
  );
});

app.get("/enroll", async (c) => {
  const token = c.req.query("token")?.trim();
  const csrfToken = ensureCsrfCookie(c);

  if (token) {
    const ipLimit = await getIpCoordinator(c.env, getClientIp(c)).checkRateLimit(
      "enroll_token",
      20,
      60_000,
    );
    if (!ipLimit.allowed) {
      return errorHtml(c, 429, "Too Many Attempts", "Please wait a moment before trying again.");
    }
    const tokenHash = await sha256Hex(token);
    const invite = await findValidInviteToken(c.env.DB, tokenHash);
    if (!invite) {
      return errorHtml(
        c,
        403,
        "Invalid Enrollment Link",
        "This enrollment link is invalid, expired, or has already been used.",
      );
    }
    const consumed = await markInviteTokenUsed(c.env.DB, invite.id);
    if (!consumed) {
      return errorHtml(
        c,
        403,
        "Enrollment Link Already Used",
        "This single-use enrollment link has already been consumed.",
      );
    }
    const user = await findUserById(c.env.DB, invite.user_id);
    if (!user || user.status !== "active") {
      return errorHtml(c, 403, "Account Unavailable", "The invited account is not active.");
    }

    const rawEnrollToken = randomToken(32);
    const nowSeconds = Math.floor(Date.now() / 1000);
    await createSession(c.env.DB, {
      tokenHash: await sha256Hex(rawEnrollToken),
      userId: user.id,
      purpose: "enroll",
      amr: ["invite"],
      authTime: nowSeconds,
      expiresAt: nowSeconds + ENROLL_TTL_SECONDS,
      ipAddress: getClientIp(c),
      userAgent: c.req.header("user-agent") ?? null,
    });
    setSessionCookie(c, COOKIE_ENROLL, rawEnrollToken, ENROLL_TTL_SECONDS);
    await writeAuditLog(c.env.DB, {
      eventType: "enroll.started",
      userId: user.id,
      actor: user.email,
      ipAddress: getClientIp(c),
    });
    return c.redirect("/enroll", 302);
  }

  const accountCtx = await getAccountSession(c);
  if (!accountCtx) {
    return errorHtml(
      c,
      403,
      "Enrollment Session Required",
      "Open a valid single-use enrollment link or sign in to manage your credentials.",
    );
  }

  const [groups, creds] = await Promise.all([
    getUserGroups(c.env.DB, accountCtx.user.id),
    listUserCredentials(c.env.DB, accountCtx.user.id),
  ]);
  return htmlResponse(
    c,
    200,
    renderEnrollPage({
      userEmail: accountCtx.user.email,
      displayName: accountCtx.user.display_name,
      groups,
      csrfToken,
      rpId: c.env.RP_ID,
      hasPassword: Boolean(accountCtx.user.password_hash),
      hasTotp: accountCtx.user.totp_enabled === 1,
      credentials: toCredentialSummaries(creds),
    }),
  );
});

app.get("/reset-password", async (c) => {
  c.header("Referrer-Policy", "no-referrer");
  const token = c.req.query("token")?.trim();
  const nowSeconds = Math.floor(Date.now() / 1000);

  if (token) {
    const ipLimit = await getIpCoordinator(c.env, getClientIp(c)).checkRateLimit(
      "pw_reset_token",
      20,
      60_000,
    );
    if (!ipLimit.allowed) {
      return errorHtml(c, 429, "Too Many Attempts", "Please wait a moment before trying again.");
    }
    const tokenHash = await sha256Hex(token);
    const resetRow = await findValidPasswordResetToken(c.env.DB, tokenHash, nowSeconds);
    const user = resetRow ? await findUserById(c.env.DB, resetRow.user_id) : null;
    if (!resetRow || !user || user.status !== "active") {
      clearCookie(c, COOKIE_PW_RESET);
      return errorHtml(
        c,
        403,
        "Invalid Password Reset Link",
        "This password reset link is invalid, expired, or has already been used.",
      );
    }
    ensureCsrfCookie(c);
    const maxAge = Math.min(Math.max(1, resetRow.expires_at - nowSeconds), PW_RESET_COOKIE_MAX_AGE_SECONDS);
    setSessionCookie(c, COOKIE_PW_RESET, token, maxAge);
    c.header("Cache-Control", "no-store");
    return c.redirect("/reset-password", 302);
  }

  const rawToken = parseCookies(c.req.header("cookie"))[COOKIE_PW_RESET];
  if (!rawToken || rawToken.length < 20) {
    return errorHtml(
      c,
      403,
      "Password Reset Link Required",
      "Open a valid single-use password reset link from your administrator.",
    );
  }
  const tokenHash = await sha256Hex(rawToken);
  const resetRow = await findValidPasswordResetToken(c.env.DB, tokenHash, nowSeconds);
  const user = resetRow ? await findUserById(c.env.DB, resetRow.user_id) : null;
  if (!resetRow || !user || user.status !== "active") {
    clearCookie(c, COOKIE_PW_RESET);
    return errorHtml(
      c,
      403,
      "Invalid Password Reset Link",
      "This password reset link is invalid, expired, or has already been used.",
    );
  }
  const csrfToken = ensureCsrfCookie(c);
  return htmlResponse(
    c,
    200,
    renderResetPasswordPage({
      userEmail: user.email,
      displayName: user.display_name,
      csrfToken,
      rpId: c.env.RP_ID,
      expiresAt: resetRow.expires_at,
    }),
  );
});

app.get("/account", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.redirect("/login", 302);
  }
  if (isUntrustedOtcSession(ssoSession)) {
    return c.redirect("/", 302);
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    clearCookie(c, COOKIE_SSO);
    return c.redirect("/login", 302);
  }
  const csrfToken = ensureCsrfCookie(c);
  const [groupRows, creds, otcs, sessions, ownedAgents, sharedAgents] = await Promise.all([
    getUserGroupsWithDetails(c.env.DB, user.id),
    listUserCredentials(c.env.DB, user.id),
    listUserOneTimeCodes(c.env.DB, user.id, 20),
    listActiveUserSessions(c.env.DB, user.id),
    listUserOwnedSshAgents(c.env.DB, user.id),
    listGroupSharedSshAgentsForUser(c.env.DB, user.id),
  ]);
  const groups = groupRows.map((g) => g.name);
  return htmlResponse(
    c,
    200,
    renderEnrollPage({
      userEmail: user.email,
      displayName: user.display_name,
      groups,
      csrfToken,
      rpId: c.env.RP_ID,
      hasPassword: Boolean(user.password_hash),
      hasTotp: user.totp_enabled === 1,
      credentials: toCredentialSummaries(creds),
      isTrustedPortal: true,
      currentSessionId: ssoSession.id,
      oneTimeCodes: toOtcSummaries(otcs),
      activeSessions: toActiveSessionSummaries(sessions, ssoSession.id),
      issuerUrl: getExpectedOrigin(c.env),
      userGroupOptions: toGroupSummaries(groupRows),
      ownedSshAgents: ownedAgents.map(toSshAgentSummary),
      sharedSshAgents: sharedAgents.map(toSshAgentSummary),
      accessLogoutUrl: getAccessLogoutUrl(c.env) ?? undefined,
    }),
  );
});

app.get("/logout", async (c) => {
  const csrfToken = ensureCsrfCookie(c);
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  let user: {
    email: string;
    displayName: string;
    isUntrusted?: boolean;
    expiresAt?: number;
  } | null = null;
  if (ssoSession) {
    const row = await findUserById(c.env.DB, ssoSession.user_id);
    if (row && row.status === "active") {
      user = {
        email: row.email,
        displayName: row.display_name,
        isUntrusted: isUntrustedOtcSession(ssoSession),
        expiresAt: ssoSession.expires_at,
      };
    }
  }
  return htmlResponse(
    c,
    200,
    renderLogoutPage({
      user,
      csrfToken,
      accessLogoutUrl: getAccessLogoutUrl(c.env) ?? undefined,
    }),
  );
});

app.post("/logout", async (c) => {
  const contentType = c.req.header("content-type") ?? "";
  let formCsrf: string | undefined;
  let includeAccess = false;
  if (contentType.includes("application/x-www-form-urlencoded")) {
    const bodyRes = await readBoundedText(c);
    if (!bodyRes.ok) {
      return c.json({ error: "Request body too large." }, 413);
    }
    const form = new URLSearchParams(bodyRes.text);
    formCsrf = form.get("csrf_token") ?? undefined;
    includeAccess = form.get("include_access") === "1" || form.get("include_access") === "true";
  } else if (contentType.includes("application/json")) {
    const body = await readJsonBody<{ includeAccess?: boolean; csrf_token?: string }>(c);
    formCsrf = body?.csrf_token;
    includeAccess = body?.includeAccess === true;
  }
  if (!(await verifyCsrfRequest(c, formCsrf))) {
    return c.json({ error: "Invalid CSRF token." }, 403);
  }
  const cookies = parseCookies(c.req.header("cookie"));
  let auditUserId: string | null = null;
  let auditActor: string | null = null;
  if (cookies[COOKIE_SSO]) {
    const tokenHash = await sha256Hex(cookies[COOKIE_SSO]);
    const existing = await findActiveSession(c.env.DB, tokenHash, "sso");
    if (existing) {
      auditUserId = existing.user_id;
      const u = await findUserById(c.env.DB, existing.user_id);
      auditActor = u?.email ?? null;
    }
    await deleteSessionByHash(c.env.DB, tokenHash);
  }
  if (cookies[COOKIE_ENROLL]) {
    await deleteSessionByHash(c.env.DB, await sha256Hex(cookies[COOKIE_ENROLL]));
  }
  clearCookie(c, COOKIE_SSO);
  clearCookie(c, COOKIE_ENROLL);
  clearCookie(c, COOKIE_PW_RESET);
  if (auditUserId) {
    await writeAuditLog(c.env.DB, {
      eventType: "auth.logout",
      userId: auditUserId,
      actor: auditActor,
      ipAddress: getClientIp(c),
      metadata: { includeAccess },
    });
  }
  const accessLogoutUrl = getAccessLogoutUrl(c.env);
  const redirectTo = includeAccess && accessLogoutUrl
    ? accessLogoutUrl
    : "/login?logged_out=1";
  const accept = c.req.header("accept") ?? "";
  if (accept.includes("application/json") || contentType.includes("application/json")) {
    return c.json({ ok: true, redirectTo, accessLogoutUrl: includeAccess ? accessLogoutUrl : null });
  }
  return c.redirect(redirectTo, 302);
});

// ---- Auth APIs ----

app.post("/api/auth/passkey/options", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("passkey_opt", 60, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const options = await createPasskeyAuthOptions(c.env.RP_ID);
  const challengeId = randomToken(24);
  const coord = await getChallengeCoordinator(c.env, challengeId);
  await coord.storeChallenge(
    challengeId,
    JSON.stringify({ type: "passkey_auth", challenge: options.challenge }),
    CHALLENGE_TTL_MS,
  );
  return c.json({ options, challengeId });
});

app.post("/api/auth/passkey/verify", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("passkey_ver", 30, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    challengeId?: string;
    credential?: Parameters<typeof verifyWebAuthnAssertion>[0]["response"];
    authorizeQuery?: string;
    returnTo?: string;
  }>(c);
  if (!body?.challengeId || !body.credential?.id) {
    return c.json({ error: "Invalid passkey verification payload." }, 400);
  }
  const coord = await getChallengeCoordinator(c.env, body.challengeId);
  const rawChallenge = await coord.consumeChallenge(body.challengeId);
  if (!rawChallenge) {
    return c.json({ error: "Challenge expired or already used." }, 400);
  }
  const parsedChallenge = JSON.parse(rawChallenge) as { type: string; challenge: string };
  if (parsedChallenge.type !== "passkey_auth") {
    return c.json({ error: "Invalid challenge type." }, 400);
  }

  const storedCred = await findCredentialById(c.env.DB, body.credential.id);
  if (!storedCred) {
    return c.json({ error: "Passkey not recognized." }, 401);
  }
  const user = await findUserById(c.env.DB, storedCred.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }

  let verified;
  try {
    verified = await verifyWebAuthnAssertion({
      response: body.credential,
      expectedChallenge: parsedChallenge.challenge,
      expectedOrigin: getExpectedOrigin(c.env),
      expectedRpId: c.env.RP_ID,
      storedCredential: storedCred,
      requireUserVerification: false,
    });
  } catch {
    return c.json({ error: "Passkey verification failed." }, 401);
  }
  if (!verified.verified) {
    return c.json({ error: "Passkey verification failed." }, 401);
  }

  await c.env.DB.prepare(
    "UPDATE webauthn_credentials SET counter = ?, backed_up = ?, last_used_at = ? WHERE id = ?",
  )
    .bind(verified.newCounter, verified.backedUp ? 1 : 0, new Date().toISOString(), storedCred.id)
    .run();

  if (!verified.userVerified) {
    const methods: string[] = [];
    if (user.password_hash) methods.push("password");
    const unusedRc = await countUnusedRecoveryCodes(c.env.DB, user.id);
    if (user.totp_enabled === 1 || unusedRc > 0) methods.push("totp");
    if (methods.length === 0) {
      return c.json(
        { error: "Passkey did not verify user presence/PIN and no step-up method is enrolled." },
        403,
      );
    }
    const stepUpToken = randomToken(32);
    const stepUpHash = await sha256Hex(stepUpToken);
    const stepCoord = await getChallengeCoordinator(c.env, stepUpHash);
    await stepCoord.storeChallenge(
      stepUpHash,
      JSON.stringify({
        type: "stepup",
        userId: user.id,
        credentialId: storedCred.id,
        authorizeQuery: body.authorizeQuery ?? "",
        returnTo: sanitizeOptionalReturnTo(body.returnTo) ?? "",
        methods,
      }),
      STEPUP_TTL_MS,
    );
    return c.json({ stepUpRequired: true, stepUpToken, methods });
  }

  await issueSsoSession(c, user, ["hwk", "user"]);
  await writeAuditLog(c.env.DB, {
    eventType: "auth.passkey_login",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { credentialId: storedCred.id },
  });
  return c.json({ ok: true, redirectTo: buildPostAuthRedirect(body.authorizeQuery, body.returnTo) });
});

app.post("/api/auth/stepup/verify", async (c) => {
  const ip = getClientIp(c);
  const ipRl = await getIpCoordinator(c.env, ip).checkRateLimit("stepup_ver", 20, 60_000);
  if (!ipRl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(ipRl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    stepUpToken?: string;
    method?: string;
    value?: string;
    password?: string;
    code?: string;
    authorizeQuery?: string;
    returnTo?: string;
  }>(c);
  if (!body?.stepUpToken) {
    return c.json({ error: "Missing step-up token." }, 400);
  }
  const stepUpHash = await sha256Hex(body.stepUpToken);
  const stepCoord = await getChallengeCoordinator(c.env, stepUpHash);
  const rawState = await stepCoord.consumeChallenge(stepUpHash);
  if (!rawState) {
    return c.json({ error: "Step-up session expired or already used." }, 400);
  }
  const state = JSON.parse(rawState) as {
    type: string;
    userId: string;
    authorizeQuery?: string;
    returnTo?: string;
    methods: string[];
  };
  if (state.type !== "stepup") {
    return c.json({ error: "Invalid step-up state." }, 400);
  }
  const userRl = await getUserCoordinator(c.env, state.userId).checkRateLimit(
    "stepup_user",
    5,
    300_000,
  );
  if (!userRl.allowed) {
    return c.json({ error: "Too many failed verification attempts." }, 429, {
      "Retry-After": String(userRl.retryAfterSeconds),
    });
  }
  const user = await findUserById(c.env.DB, state.userId);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }

  const passwordInput =
    body.password ?? (body.method === "password" ? body.value : undefined) ?? "";
  const codeInput =
    body.code ?? (body.method === "totp" ? body.value : undefined) ?? "";

  let amr: string[] | null = null;
  if (passwordInput && user.password_hash) {
    if (await verifyPassword(passwordInput, user.password_hash)) {
      amr = ["hwk", "pwd"];
    }
  } else if (codeInput) {
    const res = await verifyTotpOrRecovery(c.env, user, codeInput);
    if (res.ok && res.amrFactor) {
      amr = ["hwk", res.amrFactor];
    }
  }

  if (!amr) {
    return c.json({ error: "Step-up verification failed." }, 401);
  }

  await issueSsoSession(c, user, amr);
  await writeAuditLog(c.env.DB, {
    eventType: "auth.passkey_stepup_login",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { amr },
  });
  return c.json({
    ok: true,
    redirectTo: buildPostAuthRedirect(
      state.authorizeQuery || body.authorizeQuery,
      state.returnTo || body.returnTo,
    ),
  });
});

app.post("/api/auth/u2f/options", async (c) => {
  const ip = getClientIp(c);
  const ipCoord = getIpCoordinator(c.env, ip);
  const rl = await ipCoord.checkRateLimit("u2f_opt", 30, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{ identifier?: string; password?: string }>(c);
  const identifier = body?.identifier?.trim() ?? "";
  const password = body?.password ?? "";
  if (!identifier || !password) {
    return c.json({ error: "Email or username and password are required." }, 400);
  }

  const user = await findUserByIdentifier(c.env.DB, identifier);
  const preAuthKey = `u2f_preauth:${user ? user.id : identifier.toLowerCase()}`;
  const preAuthRl = await ipCoord.checkRateLimit(preAuthKey, 10, 300_000);
  if (!preAuthRl.allowed) {
    return c.json({ error: "Too many failed attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(preAuthRl.retryAfterSeconds),
    });
  }

  let passwordOk = false;
  if (user && user.password_hash) {
    passwordOk = await verifyPassword(password, user.password_hash);
  } else {
    const dummyHash = await getDummyPasswordHash();
    await verifyPassword(password, dummyHash);
  }
  if (!user || !passwordOk) {
    return c.json({ error: "Invalid credentials." }, 401);
  }

  const creds = await listUserCredentials(c.env.DB, user.id);
  if (creds.length === 0) {
    return c.json({ error: "No security key registered for this account." }, 400);
  }

  const options = await createU2fAuthOptions(c.env.RP_ID, creds);
  const challengeId = randomToken(24);
  const coord = await getChallengeCoordinator(c.env, challengeId);
  await coord.storeChallenge(
    challengeId,
    JSON.stringify({
      type: "u2f_auth",
      challenge: options.challenge,
      userId: user.id,
      passwordVerified: true,
    }),
    CHALLENGE_TTL_MS,
  );
  return c.json({ options, challengeId, requiresPassword: true });
});

app.post("/api/auth/u2f/verify", async (c) => {
  const ip = getClientIp(c);
  const ipCoord = getIpCoordinator(c.env, ip);
  const rl = await ipCoord.checkRateLimit("u2f_ver", 30, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    identifier?: string;
    password?: string;
    challengeId?: string;
    credential?: Parameters<typeof verifyWebAuthnAssertion>[0]["response"];
    authorizeQuery?: string;
    returnTo?: string;
  }>(c);
  if (!body?.identifier || !body.challengeId || !body.credential?.id) {
    return c.json({ error: "Invalid security key verification payload." }, 400);
  }

  const coord = await getChallengeCoordinator(c.env, body.challengeId);
  const rawChallenge = await coord.consumeChallenge(body.challengeId);
  if (!rawChallenge) {
    return c.json({ error: "Challenge expired or already used." }, 400);
  }
  const parsed = JSON.parse(rawChallenge) as {
    type: string;
    challenge: string;
    userId: string | null;
    passwordVerified?: boolean;
  };
  if (parsed.type !== "u2f_auth" || !parsed.userId) {
    return c.json({ error: "Invalid credentials." }, 401);
  }

  const preAuthRl = await ipCoord.checkRateLimit(`u2f_ver_pre:${parsed.userId}`, 10, 300_000);
  if (!preAuthRl.allowed) {
    return c.json({ error: "Too many attempts. Please wait." }, 429, {
      "Retry-After": String(preAuthRl.retryAfterSeconds),
    });
  }

  const user = await findUserById(c.env.DB, parsed.userId);
  if (!user || user.status !== "active") {
    return c.json({ error: "Invalid credentials." }, 401);
  }

  let passwordVerified = false;
  if (user.password_hash) {
    if (!body.password || !(await verifyPassword(body.password, user.password_hash))) {
      return c.json({ error: "Invalid credentials." }, 401);
    }
    passwordVerified = true;
  } else if (parsed.passwordVerified) {
    passwordVerified = true;
  }

  const userRl = await getUserCoordinator(c.env, parsed.userId).checkRateLimit(
    "u2f_user",
    10,
    300_000,
  );
  if (!userRl.allowed) {
    return c.json({ error: "Too many attempts. Please wait." }, 429, {
      "Retry-After": String(userRl.retryAfterSeconds),
    });
  }

  const storedCred = await findCredentialById(c.env.DB, body.credential.id);
  if (!storedCred || storedCred.user_id !== user.id) {
    return c.json({ error: "Invalid credentials." }, 401);
  }

  let verified;
  try {
    verified = await verifyWebAuthnAssertion({
      response: body.credential,
      expectedChallenge: parsed.challenge,
      expectedOrigin: getExpectedOrigin(c.env),
      expectedRpId: c.env.RP_ID,
      storedCredential: storedCred,
      requireUserVerification: !passwordVerified,
    });
  } catch {
    return c.json({ error: "Security key verification failed." }, 401);
  }
  if (!verified.verified) {
    return c.json({ error: "Security key verification failed." }, 401);
  }

  await c.env.DB.prepare(
    "UPDATE webauthn_credentials SET counter = ?, backed_up = ?, last_used_at = ? WHERE id = ?",
  )
    .bind(verified.newCounter, verified.backedUp ? 1 : 0, new Date().toISOString(), storedCred.id)
    .run();

  const amr = passwordVerified ? ["pwd", "hwk"] : ["hwk", "user"];
  await issueSsoSession(c, user, amr);
  await writeAuditLog(c.env.DB, {
    eventType: "auth.u2f_login",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { credentialId: storedCred.id, amr },
  });
  return c.json({ ok: true, redirectTo: buildPostAuthRedirect(body.authorizeQuery, body.returnTo) });
});

app.post("/api/auth/totp/verify", async (c) => {
  const ip = getClientIp(c);
  const ipCoord = getIpCoordinator(c.env, ip);
  const ipRl = await ipCoord.checkRateLimit("totp_ver", 30, 60_000);
  if (!ipRl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(ipRl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    identifier?: string;
    password?: string;
    code?: string;
    authorizeQuery?: string;
    returnTo?: string;
  }>(c);
  const identifier = body?.identifier?.trim() ?? "";
  const password = body?.password ?? "";
  const code = body?.code?.trim() ?? "";
  if (!identifier || !password || !code) {
    return c.json({ error: "Identifier, password, and verification code are required." }, 400);
  }

  const user = await findUserByIdentifier(c.env.DB, identifier);
  const preAuthKey = `totp:preauth:${user ? user.id : identifier.toLowerCase()}`;
  const preAuthRl = await ipCoord.checkRateLimit(preAuthKey, 5, 300_000);
  if (!preAuthRl.allowed) {
    return c.json({ error: "Too many failed attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(preAuthRl.retryAfterSeconds),
    });
  }

  if (!user || !user.password_hash) {
    // Timing equalization dummy hash check
    const dummyHash = await getDummyPasswordHash();
    await verifyPassword(password, dummyHash);
    return c.json({ error: "Invalid credentials." }, 401);
  }
  const passwordOk = await verifyPassword(password, user.password_hash);
  if (!passwordOk) {
    return c.json({ error: "Invalid credentials." }, 401);
  }

  // Only consume the global per-user TOTP bucket after password proof
  // so remote IPs cannot lock out a victim's account via bad passwords.
  const userRl = await getUserCoordinator(c.env, user.id).checkRateLimit(
    "totp:verify",
    5,
    300_000,
  );
  if (!userRl.allowed) {
    return c.json({ error: "Too many failed attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(userRl.retryAfterSeconds),
    });
  }

  const totpRes = await verifyTotpOrRecovery(c.env, user, code);
  if (!totpRes.ok || !totpRes.amrFactor) {
    await writeAuditLog(c.env.DB, {
      eventType: "auth.totp_failed",
      userId: user.id,
      actor: user.email,
      ipAddress: ip,
    });
    return c.json({ error: "Invalid verification code." }, 401);
  }

  const amr = ["pwd", totpRes.amrFactor];
  await issueSsoSession(c, user, amr);
  await writeAuditLog(c.env.DB, {
    eventType: "auth.totp_login",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { amr },
  });
  return c.json({ ok: true, redirectTo: buildPostAuthRedirect(body?.authorizeQuery, body?.returnTo) });
});

app.post("/api/auth/password-reset", async (c) => {
  const ip = getClientIp(c);
  const ipRl = await getIpCoordinator(c.env, ip).checkRateLimit("pw_reset_submit", 10, 300_000);
  if (!ipRl.allowed) {
    return c.json({ error: "Too many password reset attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(ipRl.retryAfterSeconds),
    });
  }
  const cookies = parseCookies(c.req.header("cookie"));
  const rawToken = cookies[COOKIE_PW_RESET];
  if (!rawToken || rawToken.length < 20) {
    clearCookie(c, COOKIE_PW_RESET);
    return c.json(
      { error: "Password reset session is missing or expired. Open a valid password reset link." },
      403,
    );
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  const tokenHash = await sha256Hex(rawToken);
  const resetRow = await findValidPasswordResetToken(c.env.DB, tokenHash, nowSeconds);
  const user = resetRow ? await findUserById(c.env.DB, resetRow.user_id) : null;
  if (!resetRow || !user || user.status !== "active") {
    clearCookie(c, COOKIE_PW_RESET);
    return c.json(
      { error: "This password reset link is invalid, expired, or has already been used." },
      403,
    );
  }
  const userRl = await getUserCoordinator(c.env, user.id).checkRateLimit(
    "pw_reset_user",
    10,
    300_000,
  );
  if (!userRl.allowed) {
    return c.json({ error: "Too many password reset attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(userRl.retryAfterSeconds),
    });
  }

  const body = await readJsonBody<{ newPassword?: string }>(c);
  const newPassword = body?.newPassword;
  if (typeof newPassword !== "string" || newPassword.length > 1024) {
    return c.json({ error: "Password must be between 12 and 1024 characters." }, 400);
  }
  if (newPassword.length < 12) {
    return c.json({ error: "Password must be at least 12 characters." }, 400);
  }

  const passwordHash = await hashPassword(newPassword);
  const consumed = await consumePasswordResetToken(c.env.DB, {
    id: resetRow.id,
    ipAddress: ip,
    nowSeconds,
  });
  if (!consumed) {
    clearCookie(c, COOKIE_PW_RESET);
    return c.json(
      { error: "This password reset link is invalid, expired, or has already been used." },
      403,
    );
  }

  await c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
    .bind(passwordHash, new Date().toISOString(), user.id)
    .run();
  await revokeOtherPasswordResetTokens(c.env.DB, user.id, resetRow.id);

  let clearSso = false;
  let clearEnroll = false;
  if (cookies[COOKIE_SSO]) {
    const ssoSess = await findActiveSession(c.env.DB, await sha256Hex(cookies[COOKIE_SSO]), "sso", nowSeconds);
    if (ssoSess?.user_id === user.id) clearSso = true;
  }
  if (cookies[COOKIE_ENROLL]) {
    const enrollSess = await findActiveSession(
      c.env.DB,
      await sha256Hex(cookies[COOKIE_ENROLL]),
      "enroll",
      nowSeconds,
    );
    if (enrollSess?.user_id === user.id) clearEnroll = true;
  }

  await deleteAllUserSessions(c.env.DB, user.id);
  await deleteUserAccessTokens(c.env.DB, user.id);

  clearCookie(c, COOKIE_PW_RESET);
  if (clearSso) clearCookie(c, COOKIE_SSO);
  if (clearEnroll) clearCookie(c, COOKIE_ENROLL);

  await writeAuditLog(c.env.DB, {
    eventType: "auth.password_reset_completed",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { resetId: resetRow.id },
  });

  return c.json({ ok: true, redirectTo: "/login" }, 200, { "Cache-Control": "no-store" });
});

app.post("/api/auth/otc/verify", async (c) => {
  const ip = getClientIp(c);
  const ipRl = await getIpCoordinator(c.env, ip).checkRateLimit("otc_ver_ip", 10, 300_000);
  if (!ipRl.allowed) {
    return c.json({ error: "Too many one-time code attempts. Please wait 5 minutes." }, 429, {
      "Retry-After": String(ipRl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    code?: string;
    authorizeQuery?: string;
    returnTo?: string;
  }>(c);
  const rawCode = body?.code?.trim() ?? "";
  const normCode = normalizeOneTimeCode(rawCode);
  if (!isValidNormalizedOneTimeCode(normCode)) {
    return c.json({ error: "Enter a valid 12-character one-time code (XXXX-XXXX-XXXX)." }, 400);
  }

  const codeHash = await sha256Hex(normCode);
  const row = await findOneTimeCodeByHash(c.env.DB, codeHash);
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (row) {
    const userRl = await getUserCoordinator(c.env, row.user_id).checkRateLimit(
      "otc_ver_user",
      10,
      300_000,
    );
    if (!userRl.allowed) {
      return c.json({ error: "Too many one-time code attempts. Please wait 5 minutes." }, 429, {
        "Retry-After": String(userRl.retryAfterSeconds),
      });
    }
  }
  if (!row || row.used_at || row.revoked_at || row.expires_at <= nowSeconds) {
    return c.json({ error: "Invalid, expired, or already-used one-time code." }, 401);
  }

  const user = await findUserById(c.env.DB, row.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Invalid, expired, or already-used one-time code." }, 401);
  }

  const sessionId = randomId();
  const consumed = await consumeOneTimeCode(c.env.DB, {
    id: row.id,
    sessionId,
    ipAddress: ip,
    userAgent: c.req.header("user-agent") ?? null,
    nowSeconds,
  });
  if (!consumed) {
    return c.json({ error: "Invalid, expired, or already-used one-time code." }, 401);
  }

  const rawSessionToken = randomToken(32);
  const sessionTokenHash = await sha256Hex(rawSessionToken);
  const sessionExpiresAt = nowSeconds + row.session_ttl_seconds;
  await createSession(c.env.DB, {
    id: sessionId,
    tokenHash: sessionTokenHash,
    userId: user.id,
    purpose: "sso",
    amr: ["otc"],
    authTime: nowSeconds,
    expiresAt: sessionExpiresAt,
    ipAddress: ip,
    userAgent: c.req.header("user-agent") ?? null,
  });
  setSessionCookie(c, COOKIE_SSO, rawSessionToken, row.session_ttl_seconds);

  await writeAuditLog(c.env.DB, {
    eventType: "auth.otc_login",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: {
      otcId: row.id,
      codePrefix: row.code_prefix,
      label: row.label,
      sessionId,
      sessionTtlSeconds: row.session_ttl_seconds,
      sessionExpiresAt,
    },
  });

  let redirectTo = "/";
  if (typeof body?.authorizeQuery === "string") {
    const cleaned = body.authorizeQuery.trim().replace(/^\?+/, "");
    if (cleaned) {
      const params = new URLSearchParams(cleaned);
      if (params.get("client_id") && params.get("redirect_uri")) {
        redirectTo = `/oauth2/authorize?${cleaned}`;
      }
    }
  }
  if (redirectTo === "/") {
    const safeReturn = sanitizeOptionalReturnTo(body?.returnTo);
    if (
      safeReturn &&
      !safeReturn.startsWith("/account") &&
      !safeReturn.startsWith("/enroll") &&
      !safeReturn.startsWith("/device") &&
      !safeReturn.startsWith("/ssh") &&
      !safeReturn.startsWith("/reset-password")
    ) {
      redirectTo = safeInternalRedirect(safeReturn);
    }
  }
  return c.json({ ok: true, redirectTo });
});

// ---- Account & Enrollment APIs ----

app.post("/api/account/password", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const pwRl = await getUserCoordinator(c.env, ctx.user.id).checkRateLimit(
    "pw_change",
    10,
    300_000,
  );
  if (!pwRl.allowed) {
    return c.json({ error: "Too many password change attempts. Please wait." }, 429, {
      "Retry-After": String(pwRl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{ newPassword?: string; currentPassword?: string }>(c);
  const newPassword = body?.newPassword ?? "";
  if (newPassword.length < 12 || newPassword.length > 1024) {
    return c.json({ error: "Password must be at least 12 characters." }, 400);
  }
  if (ctx.user.password_hash) {
    if (!body?.currentPassword || !(await verifyPassword(body.currentPassword, ctx.user.password_hash))) {
      return c.json({ error: "Current password is incorrect." }, 403);
    }
  }
  const passwordHash = await hashPassword(newPassword);
  await c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
    .bind(passwordHash, new Date().toISOString(), ctx.user.id)
    .run();
  await deleteOtherUserSessions(c.env.DB, ctx.user.id, ctx.session.id);
  await deleteUserAccessTokens(c.env.DB, ctx.user.id);
  try {
    await revokeAllPendingPasswordResetTokens(c.env.DB, ctx.user.id);
  } catch {
    // Best-effort cleanup if migration 0006 is not applied yet.
  }
  await writeAuditLog(c.env.DB, {
    eventType: "account.password_updated",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
  });
  return c.json({ ok: true });
});

app.post("/api/account/webauthn/register/options", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, ctx.kind);
  if (reauthResp) return reauthResp;
  const body = await readJsonBody<{ kind?: string; name?: string }>(c);
  const kind: CredentialKind | null =
    body?.kind === "passkey" || body?.kind === "u2f" ? body.kind : null;
  const name = body?.name?.trim() ?? "";
  if (!kind || name.length < 1 || name.length > 80) {
    return c.json({ error: "Valid credential kind ('passkey' or 'u2f') and name are required." }, 400);
  }
  const existing = await listUserCredentials(c.env.DB, ctx.user.id);
  const options = await createCredentialRegistrationOptions({
    rpName: c.env.RP_NAME,
    rpId: c.env.RP_ID,
    userId: ctx.user.id,
    userName: ctx.user.email,
    userDisplayName: ctx.user.display_name,
    kind,
    existingCredentials: existing,
  });
  const challengeId = randomToken(24);
  const coord = await getChallengeCoordinator(c.env, challengeId);
  await coord.storeChallenge(
    challengeId,
    JSON.stringify({
      type: "webauthn_reg",
      userId: ctx.user.id,
      kind,
      name,
      challenge: options.challenge,
    }),
    CHALLENGE_TTL_MS,
  );
  return c.json({ options, challengeId });
});

app.post("/api/account/webauthn/register/verify", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, ctx.kind);
  if (reauthResp) return reauthResp;
  const body = await readJsonBody<{
    challengeId?: string;
    kind?: string;
    name?: string;
    credential?: Parameters<typeof verifyWebAuthnRegistration>[0]["response"];
  }>(c);
  if (!body?.challengeId || !body.credential) {
    return c.json({ error: "Invalid registration payload." }, 400);
  }
  const coord = await getChallengeCoordinator(c.env, body.challengeId);
  const rawChallenge = await coord.consumeChallenge(body.challengeId);
  if (!rawChallenge) {
    return c.json({ error: "Registration challenge expired or already used." }, 400);
  }
  const state = JSON.parse(rawChallenge) as {
    type: string;
    userId: string;
    kind: CredentialKind;
    name: string;
    challenge: string;
  };
  if (state.type !== "webauthn_reg" || state.userId !== ctx.user.id) {
    return c.json({ error: "Challenge mismatch." }, 403);
  }

  let verified;
  try {
    verified = await verifyWebAuthnRegistration({
      response: body.credential,
      expectedChallenge: state.challenge,
      expectedOrigin: getExpectedOrigin(c.env),
      expectedRpId: c.env.RP_ID,
      kind: state.kind,
    });
  } catch {
    return c.json({ error: "Credential attestation verification failed." }, 400);
  }
  if (!verified.verified) {
    return c.json({ error: "Credential verification failed." }, 400);
  }

  const existing = await findCredentialById(c.env.DB, verified.credentialId);
  if (existing) {
    return c.json({ error: "This credential is already registered." }, 409);
  }

  const createdAt = new Date().toISOString();
  await c.env.DB.prepare(
    `INSERT INTO webauthn_credentials (id, user_id, kind, name, public_key, counter, transports_json, device_type, backed_up, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      verified.credentialId,
      ctx.user.id,
      state.kind,
      state.name,
      verified.publicKeyBase64Url,
      verified.counter,
      JSON.stringify(verified.transports),
      verified.deviceType,
      verified.backedUp ? 1 : 0,
      createdAt,
    )
    .run();

  await writeAuditLog(c.env.DB, {
    eventType: "account.webauthn_registered",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: { credentialId: verified.credentialId, kind: state.kind, name: state.name },
  });

  return c.json({
    ok: true,
    credential: {
      id: verified.credentialId,
      kind: state.kind,
      name: state.name,
      createdAt,
      lastUsedAt: null,
    },
  });
});

app.post("/api/account/totp/begin", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, ctx.kind);
  if (reauthResp) return reauthResp;

  const secretBytes = generateTotpSecret(20);
  const secretBase32 = base32Encode(secretBytes);
  const encrypted = await encryptSecret(secretBase32, c.env.SSO_ENCRYPTION_KEY);

  // Store pending encrypted secret in user's DO shard so existing active TOTP is untouched until confirmed
  const userCoord = getUserCoordinator(c.env, ctx.user.id);
  await userCoord.storeChallenge(
    `totp_pending:${ctx.user.id}`,
    JSON.stringify({ secretEnc: encrypted }),
    TOTP_PENDING_TTL_MS,
  );

  const otpauthUri = buildOtpauthUri({
    issuer: c.env.RP_NAME,
    accountName: ctx.user.email,
    secretBase32,
    digits: 6,
    period: 30,
    algorithm: "SHA1",
  });
  const qrSvg = renderQrSvg(otpauthUri);
  return c.json({ secretBase32, otpauthUri, qrSvg });
});

app.post("/api/account/totp/confirm", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, ctx.kind);
  if (reauthResp) return reauthResp;
  const body = await readJsonBody<{ code?: string }>(c);
  const code = body?.code?.trim() ?? "";
  if (!/^\d{6}$/.test(code.replace(/\s+/g, ""))) {
    return c.json({ error: "Enter a valid 6-digit authenticator code." }, 400);
  }

  const userCoord = getUserCoordinator(c.env, ctx.user.id);
  const rl = await userCoord.checkRateLimit("totp_confirm", 10, 600_000);
  if (!rl.allowed) {
    return c.json({ error: "Too many attempts. Restart TOTP setup." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }

  const pendingRaw = await userCoord.consumeChallenge(`totp_pending:${ctx.user.id}`);
  if (!pendingRaw) {
    return c.json({ error: "No pending TOTP setup found or it expired." }, 400);
  }
  const { secretEnc } = JSON.parse(pendingRaw) as { secretEnc: string };
  const secretBase32 = await decryptSecret(secretEnc, c.env.SSO_ENCRYPTION_KEY);
  const verifyRes = await verifyTotpCode(base32Decode(secretBase32), code, Date.now(), 1, 30, 6);
  if (!verifyRes.valid || verifyRes.matchedStep === null) {
    // Allow retry until rate limit or expiry
    await userCoord.storeChallenge(
      `totp_pending:${ctx.user.id}`,
      pendingRaw,
      TOTP_PENDING_TTL_MS,
    );
    return c.json({ error: "Verification code did not match. Try again." }, 400);
  }

  const wasTotpEnabled = ctx.user.totp_enabled === 1;
  await c.env.DB.prepare(
    "UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE id = ?",
  )
    .bind(secretEnc, verifyRes.matchedStep, new Date().toISOString(), ctx.user.id)
    .run();
  await userCoord.checkAndRecordTotpStep(ctx.user.id, verifyRes.matchedStep);

  const recoveryCodes = generateRecoveryCodes(8);
  const hashes = await Promise.all(
    recoveryCodes.map((rc) => sha256Hex(normalizeRecoveryCode(rc))),
  );
  await replaceRecoveryCodes(c.env.DB, ctx.user.id, hashes);
  if (wasTotpEnabled) {
    await deleteOtherUserSessions(c.env.DB, ctx.user.id, ctx.session.id);
    await deleteUserAccessTokens(c.env.DB, ctx.user.id);
  }

  await writeAuditLog(c.env.DB, {
    eventType: wasTotpEnabled ? "account.totp_rotated" : "account.totp_enabled",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
  });

  return c.json({ ok: true, recoveryCodes });
});

app.post("/api/account/credentials/delete", async (c) => {
  const ctx = await getAccountSession(c);
  if (!ctx) return c.json({ error: "Authentication required." }, 401);
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, ctx.kind);
  if (reauthResp) return reauthResp;
  const body = await readJsonBody<{ credentialId?: string }>(c);
  const credentialId = body?.credentialId?.trim() ?? "";
  if (!credentialId) {
    return c.json({ error: "credentialId is required." }, 400);
  }
  const allCreds = await listUserCredentials(c.env.DB, ctx.user.id);
  const target = allCreds.find((cred) => cred.id === credentialId);
  if (!target) {
    return c.json({ error: "Credential not found." }, 404);
  }
  const remainingWebAuthn = allCreds.length - 1;
  const hasTotp = ctx.user.totp_enabled === 1;
  if (remainingWebAuthn === 0 && !hasTotp) {
    return c.json(
      { error: "Cannot remove your last active MFA factor. Enroll another key or TOTP first." },
      400,
    );
  }
  await c.env.DB.prepare("DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?")
    .bind(credentialId, ctx.user.id)
    .run();
  await deleteOtherUserSessions(c.env.DB, ctx.user.id, ctx.session.id);
  await deleteUserAccessTokens(c.env.DB, ctx.user.id);
  await writeAuditLog(c.env.DB, {
    eventType: "account.webauthn_deleted",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: { credentialId, kind: target.kind },
  });
  return c.json({ ok: true });
});

// ---- Trusted-Device One-Time Code & Session Management APIs ----

app.get("/api/account/otc", async (c) => {
  const ctx = await requireTrustedSsoSession(c);
  if (!ctx) {
    return c.json({ error: "Trusted SSO session required." }, 403);
  }
  const rows = await listUserOneTimeCodes(c.env.DB, ctx.user.id, 20);
  return c.json({ oneTimeCodes: toOtcSummaries(rows) });
});

app.post("/api/account/otc/create", async (c) => {
  const ctx = await requireTrustedSsoSession(c);
  if (!ctx) {
    return c.json({ error: "Trusted SSO session required." }, 403);
  }
  const reauthResp = requireFreshMfaForAccountAction(c, ctx.session, "sso");
  if (reauthResp) return reauthResp;
  const rl = await getUserCoordinator(c.env, ctx.user.id).checkRateLimit("otc_create", 20, 300_000);
  if (!rl.allowed) {
    return c.json({ error: "Too many one-time code requests. Please wait a few minutes." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    label?: string;
    codeTtlSeconds?: number;
    sessionTtlSeconds?: number;
  }>(c);
  const label = typeof body?.label === "string" ? body.label.trim().slice(0, 64) : "";
  const codeTtlSeconds = clampOtcCodeTtl(body?.codeTtlSeconds);
  const sessionTtlSeconds = clampOtcSessionTtl(body?.sessionTtlSeconds);
  const code = generateOneTimeCode();
  const normalized = normalizeOneTimeCode(code);
  const codeHash = await sha256Hex(normalized);
  const codePrefix = normalized.slice(0, 4);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const expiresAt = nowSeconds + codeTtlSeconds;

  const created = await createOneTimeCode(c.env.DB, {
    codeHash,
    codePrefix,
    userId: ctx.user.id,
    label,
    codeTtlSeconds,
    sessionTtlSeconds,
    expiresAt,
    createdBySessionId: ctx.session.id,
    createdByIp: getClientIp(c),
  });

  const origin = getExpectedOrigin(c.env);
  const quickLoginUrl = `${origin}/login?tab=otc#otc=${encodeURIComponent(code)}`;
  const qrSvg = renderQrSvg(quickLoginUrl);

  await writeAuditLog(c.env.DB, {
    eventType: "account.otc_created",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: {
      otcId: created.id,
      codePrefix,
      label,
      codeTtlSeconds,
      sessionTtlSeconds,
      expiresAt,
    },
  });

  return c.json({
    ok: true,
    otc: {
      id: created.id,
      code,
      codePrefix,
      label,
      codeTtlSeconds,
      sessionTtlSeconds,
      expiresAt,
      quickLoginUrl,
      qrSvg,
      createdAt: created.createdAt,
    },
  });
});

app.post("/api/account/otc/revoke", async (c) => {
  const ctx = await requireTrustedSsoSession(c);
  if (!ctx) {
    return c.json({ error: "Trusted SSO session required." }, 403);
  }
  const body = await readJsonBody<{ otcId?: string }>(c);
  const otcId = body?.otcId?.trim() ?? "";
  if (!otcId) {
    return c.json({ error: "otcId is required." }, 400);
  }
  const result = await revokeOneTimeCode(c.env.DB, { id: otcId, userId: ctx.user.id });
  if (!result.ok) {
    return c.json({ error: "One-time code not found." }, 404);
  }
  await writeAuditLog(c.env.DB, {
    eventType: "account.otc_revoked",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: { otcId, deletedSession: result.deletedSession },
  });
  return c.json({ ok: true, deletedSession: result.deletedSession });
});

app.post("/api/account/sessions/revoke", async (c) => {
  const ctx = await requireTrustedSsoSession(c);
  if (!ctx) {
    return c.json({ error: "Trusted SSO session required." }, 403);
  }
  const body = await readJsonBody<{ sessionId?: string }>(c);
  const sessionId = body?.sessionId?.trim() ?? "";
  if (!sessionId) {
    return c.json({ error: "sessionId is required." }, 400);
  }
  if (sessionId === ctx.session.id) {
    return c.json({ error: "Use the Sign out button to end your current session." }, 400);
  }
  const deleted = await deleteUserSessionById(c.env.DB, ctx.user.id, sessionId);
  if (!deleted) {
    return c.json({ error: "Session not found." }, 404);
  }
  await writeAuditLog(c.env.DB, {
    eventType: "account.session_revoked",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: { sessionId },
  });
  return c.json({ ok: true });
});

app.post("/api/account/sessions/revoke-others", async (c) => {
  const ctx = await requireTrustedSsoSession(c);
  if (!ctx) {
    return c.json({ error: "Trusted SSO session required." }, 403);
  }
  const revokedCount = await deleteOtherUserSessions(c.env.DB, ctx.user.id, ctx.session.id);
  const revokedTokensCount = await deleteUserAccessTokens(c.env.DB, ctx.user.id);
  await writeAuditLog(c.env.DB, {
    eventType: "account.other_sessions_revoked",
    userId: ctx.user.id,
    actor: ctx.user.email,
    ipAddress: getClientIp(c),
    metadata: { revokedCount, revokedTokensCount },
  });
  return c.json({ ok: true, revokedCount, revokedTokensCount });
});

// ---- Admin APIs (Bearer ADMIN_API_TOKEN) ----

app.get("/api/admin/users", async (c) => {
  const usersRes = await c.env.DB.prepare(
    "SELECT id, email, username, display_name, password_hash IS NOT NULL AS has_password, totp_enabled, status, created_at, updated_at FROM users ORDER BY created_at ASC",
  ).all<{
    id: string;
    email: string;
    username: string;
    display_name: string;
    has_password: number;
    totp_enabled: number;
    status: string;
    created_at: string;
    updated_at: string;
  }>();
  const users = await Promise.all(
    usersRes.results.map(async (u) => {
      const [groups, creds] = await Promise.all([
        getUserGroups(c.env.DB, u.id),
        listUserCredentials(c.env.DB, u.id),
      ]);
      return {
        id: u.id,
        email: u.email,
        username: u.username,
        displayName: u.display_name,
        hasPassword: u.has_password === 1,
        hasTotp: u.totp_enabled === 1,
        credentialCount: creds.length,
        status: u.status,
        groups,
        createdAt: u.created_at,
      };
    }),
  );
  return c.json({ users });
});

app.post("/api/admin/users", async (c) => {
  const body = await readJsonBody<{
    email?: string;
    username?: string;
    displayName?: string;
    groups?: string[];
  }>(c);
  const email = body?.email?.trim().toLowerCase() ?? "";
  const username = body?.username?.trim().toLowerCase() ?? "";
  const displayName = body?.displayName?.trim() ?? "";
  if (!email || !email.includes("@") || !username || !displayName) {
    return c.json({ error: "email, username, and displayName are required." }, 400);
  }
  const existing = await c.env.DB.prepare(
    "SELECT id FROM users WHERE email = ? OR username = ? LIMIT 1",
  )
    .bind(email, username)
    .first<{ id: string }>();
  const userId = existing?.id ?? randomId();
  const now = new Date().toISOString();
  if (!existing) {
    await c.env.DB.prepare(
      `INSERT INTO users (id, email, username, display_name, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?)`,
    )
      .bind(userId, email, username, displayName, now, now)
      .run();
  }
  const groups = Array.isArray(body?.groups) ? body.groups : [];
  for (const g of groups) {
    if (typeof g === "string" && g.trim()) {
      await assignUserToGroup(c.env.DB, userId, g.trim());
    }
  }
  await writeAuditLog(c.env.DB, {
    eventType: existing ? "admin.user_updated" : "admin.user_created",
    userId,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { email, username, groups },
  });
  return c.json(
    {
      id: userId,
      email,
      username,
      displayName,
      groups: await getUserGroups(c.env.DB, userId),
      created: !existing,
    },
    existing ? 200 : 201,
  );
});

app.get("/api/admin/groups", async (c) => {
  const res = await c.env.DB.prepare(
    "SELECT id, name, description, created_at FROM groups ORDER BY name ASC",
  ).all();
  return c.json({ groups: res.results });
});

app.post("/api/admin/groups", async (c) => {
  const body = await readJsonBody<{ name?: string; description?: string }>(c);
  const name = body?.name?.trim() ?? "";
  if (!name) return c.json({ error: "Group name is required." }, 400);
  const group = await ensureGroup(c.env.DB, name, body?.description?.trim() ?? "");
  return c.json({ group }, 201);
});

app.post("/api/admin/users/:id/groups", async (c) => {
  const userId = c.req.param("id");
  const user = await findUserById(c.env.DB, userId);
  if (!user) return c.json({ error: "User not found." }, 404);
  const body = await readJsonBody<{ groups?: string[] }>(c);
  if (!Array.isArray(body?.groups)) {
    return c.json({ error: "groups array is required." }, 400);
  }
  await c.env.DB.prepare("DELETE FROM user_groups WHERE user_id = ?").bind(userId).run();
  for (const name of body.groups) {
    if (typeof name === "string" && name.trim()) {
      await assignUserToGroup(c.env.DB, userId, name.trim());
    }
  }
  return c.json({ userId, groups: await getUserGroups(c.env.DB, userId) });
});

app.post("/api/admin/invites", async (c) => {
  const body = await readJsonBody<{
    userId?: string;
    email?: string;
    ttlHours?: number;
  }>(c);
  let user: UserRow | null = null;
  if (body?.userId) {
    user = await findUserById(c.env.DB, body.userId);
  } else if (body?.email) {
    user = await findUserByIdentifier(c.env.DB, body.email);
  }
  if (!user || user.status !== "active") {
    return c.json({ error: "Active user not found." }, 404);
  }
  const ttlHours = Math.min(Math.max(Number(body?.ttlHours ?? 72), 1), 168);
  const rawToken = randomToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const inviteId = randomId();
  const expiresAt = Math.floor(Date.now() / 1000) + Math.floor(ttlHours * 3600);
  await c.env.DB.prepare(
    `INSERT INTO invite_tokens (id, token_hash, user_id, created_by, expires_at, created_at)
     VALUES (?, ?, ?, 'admin-api', ?, ?)`,
  )
    .bind(inviteId, tokenHash, user.id, expiresAt, new Date().toISOString())
    .run();
  const issuer = getExpectedOrigin(c.env);
  await writeAuditLog(c.env.DB, {
    eventType: "admin.invite_created",
    userId: user.id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { inviteId, ttlHours },
  });
  return c.json(
    {
      inviteId,
      userId: user.id,
      email: user.email,
      enrollUrl: `${issuer}/enroll?token=${encodeURIComponent(rawToken)}`,
      expiresAt,
    },
    201,
  );
});

// Admin password reset endpoints
app.get("/api/admin/password-resets", async (c) => {
  const userId = c.req.query("userId")?.trim() || undefined;
  const limitRaw = c.req.query("limit");
  const parsedLimit = limitRaw ? Number(limitRaw) : 50;
  const limit = Number.isFinite(parsedLimit) ? Math.floor(parsedLimit) : 50;
  const rows = await listPasswordResetTokensAdmin(c.env.DB, { userId, limit });
  return c.json({ passwordResets: toPasswordResetSummaries(rows) });
});

app.post("/api/admin/password-resets", async (c) => {
  const body = await readJsonBody<{
    userId?: string;
    email?: string;
    ttlMinutes?: number;
  }>(c);
  let user: UserRow | null = null;
  if (body?.userId) {
    user = await findUserById(c.env.DB, body.userId);
  } else if (body?.email) {
    user = await findUserByIdentifier(c.env.DB, body.email);
  }
  if (!user || user.status !== "active") {
    return c.json({ error: "Active user not found." }, 404);
  }
  const ttlMinutes = clampPasswordResetTtlMinutes(body?.ttlMinutes);
  const rawToken = randomToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = Math.floor(Date.now() / 1000) + ttlMinutes * 60;
  const created = await createPasswordResetToken(c.env.DB, {
    tokenHash,
    userId: user.id,
    createdBy: "admin-api",
    createdByIp: getClientIp(c),
    expiresAt,
  });
  const issuer = getExpectedOrigin(c.env);
  await writeAuditLog(c.env.DB, {
    eventType: "admin.password_reset_created",
    userId: user.id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { resetId: created.id, ttlMinutes, expiresAt },
  });
  return c.json(
    {
      resetId: created.id,
      userId: user.id,
      email: user.email,
      resetUrl: `${issuer}/reset-password?token=${encodeURIComponent(rawToken)}`,
      ttlMinutes,
      expiresAt,
    },
    201,
    { "Cache-Control": "no-store" },
  );
});

app.post("/api/admin/password-resets/revoke", async (c) => {
  const body = await readJsonBody<{ resetId?: string }>(c);
  const resetId = body?.resetId?.trim() ?? "";
  if (!resetId) {
    return c.json({ error: "resetId is required." }, 400);
  }
  const result = await revokePasswordResetTokenById(c.env.DB, resetId);
  if (result.status === "not_found") {
    return c.json({ error: "Password reset token not found." }, 404);
  }
  if (result.status === "already_used") {
    return c.json({ error: "Password reset token has already been used." }, 409);
  }
  if (result.status === "already_revoked") {
    return c.json({ ok: true, resetId, alreadyRevoked: true, revokedAt: result.revokedAt });
  }
  await writeAuditLog(c.env.DB, {
    eventType: "admin.password_reset_revoked",
    userId: result.row?.user_id ?? null,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { resetId },
  });
  return c.json({ ok: true, resetId, revokedAt: result.revokedAt });
});

app.get("/api/admin/clients", async (c) => {
  const res = await c.env.DB.prepare(
    "SELECT client_id, name, redirect_uris_json, require_pkce, allowed_scopes_json, created_at, updated_at FROM oidc_clients ORDER BY client_id ASC",
  ).all<{
    client_id: string;
    name: string;
    redirect_uris_json: string;
    require_pkce: number;
    allowed_scopes_json?: string;
    created_at: string;
    updated_at: string;
  }>();
  return c.json({
    clients: res.results.map((r) => {
      const parsedScopes = parseJsonStringArray(r.allowed_scopes_json);
      return {
        clientId: r.client_id,
        name: r.name,
        redirectUris: parseJsonStringArray(r.redirect_uris_json),
        requirePkce: r.require_pkce === 1,
        allowedScopes:
          parsedScopes.length > 0 ? parsedScopes : ["openid", "email", "profile", "groups"],
        createdAt: r.created_at,
        updatedAt: r.updated_at,
      };
    }),
  });
});

app.post("/api/admin/clients", async (c) => {
  const body = await readJsonBody<{
    clientId?: string;
    name?: string;
    redirectUris?: string[];
    clientSecret?: string;
    requirePkce?: boolean;
    allowedScopes?: string[];
  }>(c);
  const clientId = body?.clientId?.trim() ?? "";
  const name = body?.name?.trim() ?? "";
  const redirectUris = Array.isArray(body?.redirectUris)
    ? body.redirectUris.filter((u): u is string => typeof u === "string" && u.startsWith("https://"))
    : [];
  const clientSecret = body?.clientSecret ?? "";
  if (!clientId || !name || redirectUris.length === 0 || clientSecret.length < 16) {
    return c.json(
      { error: "clientId, name, https redirectUris[], and clientSecret (>=16 chars) are required." },
      400,
    );
  }
  let allowedScopes = ["openid", "email", "profile", "groups"];
  if (body?.allowedScopes !== undefined) {
    if (
      !Array.isArray(body.allowedScopes) ||
      body.allowedScopes.length === 0 ||
      body.allowedScopes.some((s) => typeof s !== "string" || !SUPPORTED_SCOPE_SET.has(s.trim()))
    ) {
      return c.json(
        { error: `allowedScopes must be a non-empty subset of: ${SUPPORTED_OIDC_SCOPES.join(", ")}` },
        400,
      );
    }
    allowedScopes = Array.from(new Set(body.allowedScopes.map((s) => s.trim())));
  }
  const secretHash = await sha256Hex(clientSecret);
  const requirePkce = body?.requirePkce === false ? 0 : 1;
  const now = new Date().toISOString();
  const existing = await findOidcClient(c.env.DB, clientId);
  if (existing) {
    await c.env.DB.prepare(
      `UPDATE oidc_clients
       SET client_secret_hash = ?, name = ?, redirect_uris_json = ?, require_pkce = ?, allowed_scopes_json = ?, updated_at = ?
       WHERE client_id = ?`,
    )
      .bind(
        secretHash,
        name,
        JSON.stringify(redirectUris),
        requirePkce,
        JSON.stringify(allowedScopes),
        now,
        clientId,
      )
      .run();
  } else {
    await c.env.DB.prepare(
      `INSERT INTO oidc_clients (client_id, client_secret_hash, name, redirect_uris_json, require_pkce, allowed_scopes_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        clientId,
        secretHash,
        name,
        JSON.stringify(redirectUris),
        requirePkce,
        JSON.stringify(allowedScopes),
        now,
        now,
      )
      .run();
  }
  await writeAuditLog(c.env.DB, {
    eventType: existing ? "admin.client_updated" : "admin.client_created",
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { clientId, redirectUris, requirePkce: requirePkce === 1, allowedScopes },
  });
  return c.json(
    {
      clientId,
      name,
      redirectUris,
      requirePkce: requirePkce === 1,
      allowedScopes,
      created: !existing,
    },
    existing ? 200 : 201,
  );
});

// ---- Device Flow & SSH CA APIs ----

async function handleDeviceDecision(c: AppContext, decision: "approved" | "denied") {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  if (!ssoSession || !user || user.status !== "active") {
    return c.json(
      { error: "Authentication required.", reauthUrl: "/login?return_to=%2Fdevice" },
      401,
    );
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      {
        error: "Device authorization is disabled on temporary untrusted-device sessions.",
        reauthUrl: "/login?return_to=%2Fdevice",
      },
      403,
    );
  }
  if (!isFreshMfaSession(ssoSession.auth_time, amr)) {
    return c.json(
      {
        error: "Fresh MFA authentication (within 1 hour) is required.",
        reauthUrl: "/login?return_to=%2Fdevice",
      },
      403,
    );
  }

  const body = await readJsonBody<{ userCode?: string }>(c);
  const rawCode = body?.userCode?.trim() ?? "";
  const normCode = normalizeUserCode(rawCode);
  if (normCode.length < 6) {
    return c.json({ error: "Enter a valid device user code." }, 400);
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("device_lookup", 5, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("device_lookup", 5, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return c.json(
      { error: "Too many device code attempts. Please wait 10 minutes." },
      429,
      { "Retry-After": String(Math.max(ipRl.retryAfterSeconds, userRl.retryAfterSeconds, 60)) },
    );
  }

  const row = await findDeviceCodeByUserHash(c.env.DB, await sha256Hex(normCode));
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (!row || row.expires_at <= nowSeconds || row.status !== "pending") {
    return c.json({ error: "Device code is invalid, expired, or already used." }, 404);
  }

  const updated = await decideDeviceCode(c.env.DB, {
    id: row.id,
    decision,
    userId: user.id,
    amr,
    authTime: ssoSession.auth_time,
    nowSeconds,
  });
  if (!updated) {
    return c.json({ error: "Device code has already been processed." }, 409);
  }

  await writeAuditLog(c.env.DB, {
    eventType: decision === "approved" ? "device.approved" : "device.denied",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: { clientId: row.client_id, scope: row.scope },
  });

  return c.json({ ok: true, decision, userCode: formatDeviceUserCode(normCode) });
}

app.post("/api/device/approve", (c) => handleDeviceDecision(c, "approved"));
app.post("/api/device/deny", (c) => handleDeviceDecision(c, "denied"));

app.get("/api/ssh/ca.pub", (c) => {
  const pubRaw = decodeBase64Raw(c.env.SSH_CA_ED25519_PUB_RAW_B64);
  return new Response(formatOpenSshEd25519Pubkey(pubRaw), {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
});

app.get("/api/ssh/revoked-serials", async (c) => {
  const revokedSerials = await listRevokedSshSerials(c.env.DB);
  return c.json(
    { revokedSerials, generatedAt: new Date().toISOString() },
    200,
    { "Cache-Control": "public, max-age=60" },
  );
});

app.get("/api/ssh/revoked.krl", async (c) => {
  const pubRaw = decodeBase64Raw(c.env.SSH_CA_ED25519_PUB_RAW_B64);
  const revokedSerials = await listRevokedSshSerials(c.env.DB);
  const krlBytes = buildOpenSshKrl({
    caPubkeyRaw: pubRaw,
    revokedSerials,
  });
  return new Response(krlBytes, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Cache-Control": "public, max-age=60",
    },
  });
});

const IDENT_RE = /^[a-zA-Z0-9._-]{1,64}$/;

app.post("/api/ssh/agent/link/start", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("ssh_agent_link_start", 10, 600_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded for SSH agent linking." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }

  const body = await readJsonBody<{
    routerName?: string;
    allowedUsers?: string[] | string;
  }>(c);
  const routerName = body?.routerName?.trim() ?? "";
  if (!IDENT_RE.test(routerName)) {
    return c.json({ error: "Invalid routerName." }, 400);
  }
  const allowedParsed = normalizeAllowedUsersInput(body?.allowedUsers);
  if (!allowedParsed.ok) {
    return c.json({ error: allowedParsed.error }, 400);
  }

  const ttlMs = SSH_AGENT_SESSION_TTL_SECONDS * 1000;
  let userCode = "";
  let pollToken = "";
  let created = false;
  for (let attempt = 0; attempt < 3; attempt++) {
    userCode = generateDeviceUserCode();
    const normCode = normalizeUserCode(userCode);
    pollToken = randomToken(32);
    const pollTokenHash = await sha256Hex(pollToken);
    const coord = getSshLinkCoordinator(c.env, normCode);
    created = await coord.createSshLinkSession({
      code: normCode,
      pollTokenHash,
      routerName,
      allowedUsersCsv: allowedParsed.csv,
      agentIp: ip.slice(0, 64),
      ttlMs,
    });
    if (created) break;
  }
  if (!created) {
    return c.json({ error: "Failed to allocate unique agent linking code." }, 503);
  }

  const issuer = getExpectedOrigin(c.env);
  return c.json(
    {
      code: userCode,
      url: `${issuer}/ssh/link/${userCode}`,
      pollToken,
      expiresIn: SSH_AGENT_SESSION_TTL_SECONDS,
    },
    201,
    { "Cache-Control": "no-store" },
  );
});

app.post("/api/ssh/agent/link/wait", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("ssh:agent:link:wait", 60, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    code?: string;
    pollToken?: string;
    waitMs?: number;
  }>(c);
  const normCode = normalizeUserCode(body?.code?.trim() ?? "");
  const pollToken = body?.pollToken?.trim() ?? "";
  if (normCode.length < 6 || !pollToken) {
    return c.json({ error: "Valid code and pollToken are required." }, 400);
  }
  const waitMs =
    typeof body?.waitMs === "number" && Number.isFinite(body.waitMs)
      ? Math.min(Math.max(Math.floor(body.waitMs), 0), 20_000)
      : 20_000;

  const coord = getSshLinkCoordinator(c.env, normCode);
  const result = await coord.waitSshLinkSession(normCode, await sha256Hex(pollToken), waitMs);
  if (result.status === "unauthorized") {
    return c.json({ error: "Unauthorized" }, 401);
  }
  if (result.status === "not_found") {
    return c.json({ error: "SSH agent link session not found or already consumed." }, 404);
  }
  if (result.status === "approved") {
    try {
      const parsed = JSON.parse(result.resultJson ?? "{}") as Record<string, unknown>;
      return c.json({ status: "approved", ...parsed }, 200, { "Cache-Control": "no-store" });
    } catch {
      return c.json({ error: "Corrupt SSH agent link payload." }, 500);
    }
  }
  return c.json({ status: result.status }, 200, { "Cache-Control": "no-store" });
});

app.post("/api/ssh/agent/session", async (c) => {
  const agentAuth = agentAuthByRequest.get(c.req.raw);
  if (!agentAuth) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  const body = await readJsonBody<{
    routerName?: string;
    targetUser?: string;
    clientIp?: string;
    clientVersion?: string;
    publicKey?: string;
  }>(c);
  const routerName = body?.routerName?.trim() ?? "";
  const targetUser = body?.targetUser?.trim() ?? "";
  const clientIp = (body?.clientIp?.trim() ?? "").slice(0, 64);
  const clientVersion = (body?.clientVersion?.trim() ?? "").slice(0, 128);
  const publicKey = body?.publicKey?.trim() ?? "";

  if (!IDENT_RE.test(routerName)) {
    return c.json({ error: "Invalid routerName." }, 400);
  }
  if (!IDENT_RE.test(targetUser)) {
    return c.json({ error: "Invalid targetUser." }, 400);
  }
  if (!clientIp) {
    return c.json({ error: "clientIp is required." }, 400);
  }
  try {
    parseOpenSshEd25519Pubkey(publicKey);
  } catch (err) {
    return c.json(
      { error: err instanceof Error ? err.message : "Invalid ssh-ed25519 public key." },
      400,
    );
  }

  let agentId: string | null = null;
  let effectiveRouterName = routerName;
  if (agentAuth.mode === "linked") {
    const allowedUsers = parseAllowedUsersCsv(agentAuth.agent.allowed_users_csv);
    if (!allowedUsers.includes(targetUser)) {
      return c.json(
        { error: `Account "${targetUser}" is not allowed on this linked SSH agent.` },
        403,
      );
    }
    agentId = agentAuth.agent.id;
    effectiveRouterName = agentAuth.agent.name || agentAuth.agent.hostname || routerName;
    await touchSshAgentLastSeen(c.env.DB, agentAuth.agent.id, getClientIp(c));
  }

  const rlKey = agentId ? `agent:${agentId}` : `router:${routerName}`;
  const rl = await getIpCoordinator(c.env, rlKey).checkRateLimit(
    "ssh_agent_session",
    60,
    60_000,
  );
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded for router." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }

  const ttlMs = SSH_AGENT_SESSION_TTL_SECONDS * 1000;
  let userCode = "";
  let pollToken = "";
  let created = false;
  for (let attempt = 0; attempt < 3; attempt++) {
    userCode = generateDeviceUserCode();
    const normCode = normalizeUserCode(userCode);
    pollToken = randomToken(32);
    const pollTokenHash = await sha256Hex(pollToken);
    const coord = getSshSessionCoordinator(c.env, normCode);
    created = await coord.createSshSession({
      code: normCode,
      pollTokenHash,
      routerName: effectiveRouterName,
      targetUser,
      clientIp,
      clientVersion,
      publicKey,
      agentId,
      agentIp: getClientIp(c).slice(0, 64),
      ttlMs,
    });
    if (created) break;
  }
  if (!created) {
    return c.json({ error: "Failed to allocate unique SSH approval code." }, 503);
  }

  const issuer = getExpectedOrigin(c.env);
  return c.json(
    {
      code: userCode,
      url: `${issuer}/ssh/${userCode}`,
      pollToken,
      expiresIn: SSH_AGENT_SESSION_TTL_SECONDS,
    },
    201,
    { "Cache-Control": "no-store" },
  );
});

app.post("/api/ssh/agent/wait", async (c) => {
  const ip = getClientIp(c);
  const rl = await getIpCoordinator(c.env, ip).checkRateLimit("ssh:agent:wait", 120, 60_000);
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    code?: string;
    pollToken?: string;
    waitMs?: number;
  }>(c);
  const normCode = normalizeUserCode(body?.code?.trim() ?? "");
  const pollToken = body?.pollToken?.trim() ?? "";
  if (normCode.length < 6 || !pollToken) {
    return c.json({ error: "Valid code and pollToken are required." }, 400);
  }
  const waitMs =
    typeof body?.waitMs === "number" && Number.isFinite(body.waitMs)
      ? Math.min(Math.max(Math.floor(body.waitMs), 0), 20_000)
      : 20_000;

  const coord = getSshSessionCoordinator(c.env, normCode);
  const result = await coord.waitSshSession(normCode, await sha256Hex(pollToken), waitMs);
  if (result.status === "unauthorized") {
    return c.json({ error: "Unauthorized" }, 401);
  }
  if (result.status === "not_found") {
    return c.json({ error: "SSH session not found or already consumed." }, 404);
  }
  if (result.status === "approved") {
    try {
      const parsed = JSON.parse(result.resultJson ?? "{}") as Record<string, unknown>;
      return c.json({ status: "approved", ...parsed }, 200, { "Cache-Control": "no-store" });
    } catch {
      return c.json({ error: "Corrupt SSH session payload." }, 500);
    }
  }
  return c.json({ status: result.status }, 200, { "Cache-Control": "no-store" });
});

async function renderSshLinkRoute(c: AppContext, rawCode: string): Promise<Response> {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  const freshMfa = Boolean(
    ssoSession &&
      isTrustedSsoSession(ssoSession) &&
      user &&
      user.status === "active" &&
      isFreshMfaSession(ssoSession.auth_time, amr),
  );
  if (!freshMfa || !user) {
    const targetPath = rawCode ? `/ssh/link/${encodeURIComponent(rawCode)}` : "/ssh/link";
    return c.redirect(`/login?return_to=${encodeURIComponent(targetPath)}`, 302);
  }

  const csrfToken = ensureCsrfCookie(c);
  const groupRows = await getUserGroupsWithDetails(c.env.DB, user.id);
  const groups = groupRows.map((g) => g.name);
  const groupOptions = toGroupSummaries(groupRows);

  if (!rawCode) {
    return htmlResponse(
      c,
      200,
      renderSshLinkPage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        groupOptions,
        csrfToken,
      }),
    );
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("ssh_link_lookup", 10, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("ssh_link_lookup", 10, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return htmlResponse(
      c,
      429,
      renderSshLinkPage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        groupOptions,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "Too many SSH agent link lookups. Please wait 10 minutes before trying again.",
      }),
    );
  }

  const normCode = normalizeUserCode(rawCode);
  const sess = await getSshLinkCoordinator(c.env, normCode).getSshLinkSession(normCode);
  if (!sess || sess.status !== "pending") {
    return htmlResponse(
      c,
      400,
      renderSshLinkPage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        groupOptions,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "SSH agent link code is invalid, expired, or has already been used.",
      }),
    );
  }

  return htmlResponse(
    c,
    200,
    renderSshLinkPage({
      userEmail: user.email,
      displayName: user.display_name,
      groups,
      groupOptions,
      csrfToken,
      userCode: formatDeviceUserCode(sess.code),
      routerName: sess.routerName,
      allowedUsersCsv: sess.allowedUsersCsv,
      agentIp: sess.agentIp,
      browserIp: ip,
      expiresAt: sess.expiresAt,
    }),
  );
}

app.get("/ssh/link", (c) => renderSshLinkRoute(c, c.req.query("code")?.trim() ?? ""));
app.get("/ssh/link/:code", (c) => renderSshLinkRoute(c, c.req.param("code").trim()));

async function handleSshLinkWebDecision(c: AppContext, decision: "approved" | "denied") {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  if (!ssoSession || !user || user.status !== "active") {
    return c.json(
      { error: "Authentication required.", reauthUrl: "/login?return_to=%2Fssh%2Flink" },
      401,
    );
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      {
        error: "SSH agent linking is disabled on temporary untrusted-device sessions.",
        reauthUrl: "/login?return_to=%2Fssh%2Flink",
      },
      403,
    );
  }
  if (!isFreshMfaSession(ssoSession.auth_time, amr)) {
    return c.json(
      {
        error: "Fresh MFA authentication (within 1 hour) is required.",
        reauthUrl: "/login?return_to=%2Fssh%2Flink",
      },
      403,
    );
  }

  const body = await readJsonBody<{
    code?: string;
    name?: string;
    allowedUsers?: string[] | string;
    allowedGroupId?: string | null;
    allowGroupRoot?: boolean;
  }>(c);
  const normCode = normalizeUserCode(body?.code?.trim() ?? "");
  if (normCode.length < 6) {
    return c.json({ error: "Enter a valid agent linking verification code." }, 400);
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("ssh_link_decide", 10, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("ssh_link_decide", 10, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return c.json(
      { error: "Too many SSH agent linking attempts. Please wait 10 minutes." },
      429,
      { "Retry-After": String(Math.max(ipRl.retryAfterSeconds, userRl.retryAfterSeconds, 60)) },
    );
  }

  const coord = getSshLinkCoordinator(c.env, normCode);
  const sess = await coord.getSshLinkSession(normCode);
  if (!sess || sess.status !== "pending") {
    return c.json({ error: "SSH agent link code is invalid, expired, or already used." }, 404);
  }

  if (decision === "denied") {
    const resolved = await coord.resolveSshLinkSession(normCode, "denied", null);
    if (!resolved) {
      return c.json({ error: "SSH agent link request has already been processed." }, 409);
    }
    await writeAuditLog(c.env.DB, {
      eventType: "ssh.agent_link_denied",
      userId: user.id,
      actor: user.email,
      ipAddress: ip,
      metadata: { routerName: sess.routerName, agentIp: sess.agentIp },
    });
    return c.json({ ok: true, decision: "denied", code: formatDeviceUserCode(normCode) });
  }

  const displayName = (body?.name?.trim() || sess.routerName).slice(0, 64);
  if (!displayName) {
    return c.json({ error: "Agent display name is required." }, 400);
  }

  const defaultUsers = parseAllowedUsersCsv(sess.allowedUsersCsv);
  const allowedParsed = normalizeAllowedUsersInput(
    body?.allowedUsers,
    defaultUsers.length > 0 ? defaultUsers : ["root", "ubuntu"],
  );
  if (!allowedParsed.ok) {
    return c.json({ error: allowedParsed.error }, 400);
  }

  const rawGroupId =
    typeof body?.allowedGroupId === "string" ? body.allowedGroupId.trim() : "";
  let allowedGroupId: string | null = null;
  let allowedGroupName: string | null = null;
  if (rawGroupId) {
    const memberGroup = await userBelongsToGroupId(c.env.DB, user.id, rawGroupId);
    if (!memberGroup) {
      return c.json(
        { error: "You can only grant access to an identity group that you belong to." },
        403,
      );
    }
    allowedGroupId = memberGroup.id;
    allowedGroupName = memberGroup.name;
  }

  const agentId = generateSshAgentId();
  const agentToken = `bha_${randomToken(32)}`;
  const tokenHash = await sha256Hex(agentToken);
  const tokenPrefix = agentToken.slice(0, 10);

  const allowGroupRoot = Boolean(allowedGroupId && body?.allowGroupRoot === true);

  await createSshAgent(c.env.DB, {
    id: agentId,
    tokenHash,
    tokenPrefix,
    ownerUserId: user.id,
    hostname: sess.routerName,
    name: displayName,
    allowedUsersCsv: allowedParsed.csv,
    allowedGroupId,
    allowGroupRoot,
    createdByIp: ip,
  });

  const resultJson = JSON.stringify({
    agentId,
    token: agentToken,
    name: displayName,
    hostname: sess.routerName,
    allowedUsers: allowedParsed.users,
    ownerEmail: user.email,
    allowedGroupId,
    allowedGroupName,
  });
  const resolved = await coord.resolveSshLinkSession(normCode, "approved", resultJson);
  if (!resolved) {
    await deleteSshAgentHard(c.env.DB, agentId);
    return c.json({ error: "SSH agent link request expired or was already processed." }, 409);
  }

  await writeAuditLog(c.env.DB, {
    eventType: "ssh.agent_linked",
    userId: user.id,
    actor: user.email,
    ipAddress: ip,
    metadata: {
      agentId,
      hostname: sess.routerName,
      name: displayName,
      allowedUsers: allowedParsed.users,
      allowedGroupId,
      allowedGroupName,
      allowGroupRoot,
      agentIp: sess.agentIp,
    },
  });

  return c.json({
    ok: true,
    decision: "approved",
    agent: {
      id: agentId,
      name: displayName,
      hostname: sess.routerName,
      allowedUsers: allowedParsed.users,
      allowedGroupId,
      allowedGroupName,
      allowGroupRoot,
    },
  });
}

app.post("/api/ssh/web/link/approve", (c) => handleSshLinkWebDecision(c, "approved"));
app.post("/api/ssh/web/link/deny", (c) => handleSshLinkWebDecision(c, "denied"));

async function renderSshApproveRoute(c: AppContext, rawCode: string): Promise<Response> {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  const freshMfa = Boolean(
    ssoSession &&
      isTrustedSsoSession(ssoSession) &&
      user &&
      user.status === "active" &&
      isFreshMfaSession(ssoSession.auth_time, amr),
  );
  if (!freshMfa || !user) {
    const targetPath = rawCode ? `/ssh/${encodeURIComponent(rawCode)}` : "/ssh";
    return c.redirect(`/login?return_to=${encodeURIComponent(targetPath)}`, 302);
  }

  const csrfToken = ensureCsrfCookie(c);
  const groups = await getUserGroups(c.env.DB, user.id);

  if (!rawCode) {
    return htmlResponse(
      c,
      200,
      renderSshApprovePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
      }),
    );
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("ssh_lookup", 10, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("ssh_lookup", 10, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return htmlResponse(
      c,
      429,
      renderSshApprovePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "Too many SSH code lookups. Please wait 10 minutes before trying again.",
      }),
    );
  }

  const normCode = normalizeUserCode(rawCode);
  const sess = await getSshSessionCoordinator(c.env, normCode).getSshSession(normCode);
  if (!sess || sess.status !== "pending") {
    return htmlResponse(
      c,
      400,
      renderSshApprovePage({
        userEmail: user.email,
        displayName: user.display_name,
        groups,
        csrfToken,
        userCode: formatDeviceUserCode(rawCode),
        error: "SSH login code is invalid, expired, or has already been used.",
      }),
    );
  }

  let agentOwnerEmail: string | undefined;
  let accessGrantLabel: string | undefined;
  let canDecide = true;
  let authError: string | undefined;
  if (sess.agentId) {
    const authz = await authorizeUserForLinkedAgent(c.env.DB, user.id, sess.agentId);
    if (!authz.ok) {
      canDecide = false;
      authError = authz.error;
      agentOwnerEmail = authz.agent?.owner_email;
    } else {
      agentOwnerEmail = authz.agent.owner_email;
      accessGrantLabel = authz.accessGrantLabel;
      if (
        !authz.isOwner &&
        sess.targetUser === "root" &&
        authz.agent.allow_group_root !== 1 &&
        !groups.includes("admins")
      ) {
        canDecide = false;
        authError =
          "Root login on this shared SSH agent is disabled for non-owner group members. The agent owner can enable it on /account.";
      }
    }
  }

  return htmlResponse(
    c,
    canDecide ? 200 : 403,
    renderSshApprovePage({
      userEmail: user.email,
      displayName: user.display_name,
      groups,
      csrfToken,
      userCode: formatDeviceUserCode(sess.code),
      routerName: sess.routerName,
      targetUser: sess.targetUser,
      sshClientIp: sess.clientIp,
      agentIp: sess.agentIp ?? undefined,
      browserIp: ip,
      isLegacySharedToken: !sess.agentId,
      expiresAt: sess.expiresAt,
      agentOwnerEmail,
      accessGrantLabel,
      canDecide,
      error: authError,
    }),
  );
}

app.get("/ssh", (c) => renderSshApproveRoute(c, c.req.query("code")?.trim() ?? ""));
app.get("/ssh/:code", (c) => renderSshApproveRoute(c, c.req.param("code").trim()));

async function handleSshWebDecision(c: AppContext, decision: "approved" | "denied") {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  const user = ssoSession ? await findUserById(c.env.DB, ssoSession.user_id) : null;
  const amr = ssoSession ? parseJsonStringArray(ssoSession.amr_json) : [];
  if (!ssoSession || !user || user.status !== "active") {
    return c.json(
      { error: "Authentication required.", reauthUrl: "/login?return_to=%2Fssh" },
      401,
    );
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      {
        error: "SSH approval is disabled on temporary untrusted-device sessions.",
        reauthUrl: "/login?return_to=%2Fssh",
      },
      403,
    );
  }
  if (!isFreshMfaSession(ssoSession.auth_time, amr)) {
    return c.json(
      {
        error: "Fresh MFA authentication (within 1 hour) is required.",
        reauthUrl: "/login?return_to=%2Fssh",
      },
      403,
    );
  }

  const body = await readJsonBody<{ code?: string }>(c);
  const normCode = normalizeUserCode(body?.code?.trim() ?? "");
  if (normCode.length < 6) {
    return c.json({ error: "Enter a valid SSH verification code." }, 400);
  }

  const ip = getClientIp(c);
  const [ipRl, userRl] = await Promise.all([
    getIpCoordinator(c.env, ip).checkRateLimit("ssh_decide", 10, 600_000),
    getUserCoordinator(c.env, user.id).checkRateLimit("ssh_decide", 10, 600_000),
  ]);
  if (!ipRl.allowed || !userRl.allowed) {
    return c.json(
      { error: "Too many SSH approval attempts. Please wait 10 minutes." },
      429,
      { "Retry-After": String(Math.max(ipRl.retryAfterSeconds, userRl.retryAfterSeconds, 60)) },
    );
  }

  const coord = getSshSessionCoordinator(c.env, normCode);
  const sess = await coord.getSshSession(normCode);
  if (!sess || sess.status !== "pending") {
    return c.json({ error: "SSH login code is invalid, expired, or already used." }, 404);
  }

  let linkedAgent: SshAgentDetailRow | null = null;
  let linkedAgentIsOwner = false;
  if (sess.agentId) {
    const agentAuthz = await authorizeUserForLinkedAgent(c.env.DB, user.id, sess.agentId);
    if (!agentAuthz.ok) {
      return c.json({ error: agentAuthz.error }, agentAuthz.status);
    }
    linkedAgent = agentAuthz.agent;
    linkedAgentIsOwner = agentAuthz.isOwner;
  }

  if (decision === "denied") {
    const resolved = await coord.resolveSshSession(normCode, "denied", null);
    if (!resolved) {
      return c.json({ error: "SSH login request has already been processed." }, 409);
    }
    await writeAuditLog(c.env.DB, {
      eventType: "ssh.agent_denied",
      userId: user.id,
      actor: user.email,
      ipAddress: ip,
      metadata: {
        routerName: sess.routerName,
        targetUser: sess.targetUser,
        sshClientIp: sess.clientIp,
        ...(linkedAgent ? { agentId: linkedAgent.id } : {}),
      },
    });
    return c.json({ ok: true, decision: "denied", code: formatDeviceUserCode(normCode) });
  }

  const groups = await getUserGroups(c.env.DB, user.id);
  let signedRes: { status: number; body: Record<string, unknown> };
  if (linkedAgent) {
    if (
      !linkedAgentIsOwner &&
      sess.targetUser === "root" &&
      linkedAgent.allow_group_root !== 1 &&
      !groups.includes("admins")
    ) {
      return c.json(
        {
          error:
            "Root login on this shared SSH agent is disabled for non-owner group members. The agent owner can enable it on /account.",
        },
        403,
      );
    }
    const allowedUsers = parseAllowedUsersCsv(linkedAgent.allowed_users_csv);
    if (!allowedUsers.includes(sess.targetUser)) {
      return c.json(
        { error: `Account "${sess.targetUser}" is not allowed on this SSH agent.` },
        403,
      );
    }
    const scopedPrincipal = buildLinkedAgentPrincipal(linkedAgent.id, sess.targetUser);
    signedRes = await issueSignedSshCertificate(c, {
      user,
      groups,
      amr,
      authTime: ssoSession.auth_time,
      issuedVia: "linked-agent",
      publicKey: sess.publicKey,
      agentScopedPrincipals: [scopedPrincipal],
      agentId: linkedAgent.id,
      ttlSeconds: SSH_AGENT_CERT_TTL_SECONDS,
      enforceFreshMfaForAdmin: false,
      routerName: IDENT_RE.test(linkedAgent.hostname) ? linkedAgent.hostname : sess.routerName,
      sshClientIp: sess.clientIp,
    });
  } else {
    const authz = resolveTargetUserPrincipals(groups, user.username, sess.targetUser);
    if (!authz.ok) {
      return c.json({ error: authz.error }, 403);
    }
    signedRes = await issueSignedSshCertificate(c, {
      user,
      groups,
      amr,
      authTime: ssoSession.auth_time,
      issuedVia: "router-agent",
      publicKey: sess.publicKey,
      requestedPrincipals: authz.principals,
      ttlSeconds: SSH_AGENT_CERT_TTL_SECONDS,
      enforceFreshMfaForAdmin: true,
      routerName: sess.routerName,
      sshClientIp: sess.clientIp,
      sourceAddressCidr: "127.0.0.1/32,::1/128",
    });
  }
  if (signedRes.status !== 200) {
    return c.json(signedRes.body, signedRes.status as 400);
  }

  const resultJson = JSON.stringify({
    ...signedRes.body,
    email: user.email,
    routerName: sess.routerName,
    targetUser: sess.targetUser,
  });
  const resolved = await coord.resolveSshSession(normCode, "approved", resultJson);
  if (!resolved) {
    const serial = Number(signedRes.body.serial);
    if (Number.isInteger(serial) && serial > 0) {
      await revokeSshCertBySerial(c.env.DB, serial, "session_race_expired");
    }
    return c.json({ error: "SSH login request expired or was already processed." }, 409);
  }

  return c.json({
    ok: true,
    decision: "approved",
    serial: signedRes.body.serial,
    routerName: sess.routerName,
    targetUser: sess.targetUser,
  });
}

app.post("/api/ssh/web/approve", (c) => handleSshWebDecision(c, "approved"));
app.post("/api/ssh/web/deny", (c) => handleSshWebDecision(c, "denied"));

const SERVICE_PRINCIPAL_NAME_RE = /^[a-zA-Z0-9._-]{3,64}$/;
const SERVICE_PRINCIPAL_ENTRY_RE = /^[a-zA-Z0-9._-]{1,96}$/;
const RUN_LABEL_RE = /^[a-zA-Z0-9._:-]{1,64}$/;

function toServicePrincipalSummary(row: SshServicePrincipalDetailRow) {
  return {
    id: row.id,
    name: row.name,
    ownerUserId: row.owner_user_id,
    ownerEmail: row.owner_email,
    ownerDisplayName: row.owner_display_name,
    authType: row.auth_type,
    tokenPrefix: row.token_prefix,
    allowedPrincipals: parseJsonStringArray(row.allowed_principals_json),
    maxTtlSeconds: row.max_ttl_seconds,
    allowedCallerCidrs: parseJsonStringArray(row.allowed_caller_cidrs_json),
    certSourceAddress: row.cert_source_address,
    allowPty: row.allow_pty === 1,
    allowPortForwarding: row.allow_port_forwarding === 1,
    allowAgentForwarding: row.allow_agent_forwarding === 1,
    allowUserRc: row.allow_user_rc === 1,
    lastUsedAt: row.last_used_at,
    lastUsedIp: row.last_used_ip,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function decodeUnverifiedJwtIssuer(token: string): string | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const raw = new TextDecoder().decode(base64UrlDecode(parts[1]));
    const parsed = JSON.parse(raw) as { iss?: unknown };
    return typeof parsed.iss === "string" && parsed.iss.trim() ? parsed.iss.trim() : null;
  } catch {
    return null;
  }
}

app.post("/api/ssh/service/sign", async (c) => {
  const callerIp = getClientIp(c);
  const ipRl = await getIpCoordinator(c.env, callerIp).checkRateLimit(
    "ssh_service_sign_ip",
    60,
    600_000,
  );
  if (!ipRl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(ipRl.retryAfterSeconds),
    });
  }

  const body = await readJsonBody<{
    clientAssertion?: string;
    publicKey?: string;
    principals?: string[] | string;
    ttlSeconds?: number;
    runLabel?: string;
  }>(c);
  if (!body?.publicKey || typeof body.publicKey !== "string") {
    return c.json({ error: "publicKey is required." }, 400);
  }
  const trimmedPubKey = body.publicKey.trim();

  const authHeader = c.req.header("authorization") ?? "";
  const bearerMatch = /^Bearer\s+(\S+)\s*$/i.exec(authHeader);

  let sp: SshServicePrincipalDetailRow | null = null;
  let jwtAssertion = "";
  if (body.clientAssertion && typeof body.clientAssertion === "string") {
    jwtAssertion = body.clientAssertion.trim();
    const issuerId = decodeUnverifiedJwtIssuer(jwtAssertion);
    if (!issuerId) {
      return c.json({ error: "Invalid client assertion." }, 401);
    }
    const found = await findSshServicePrincipalById(c.env.DB, issuerId);
    if (!found || found.auth_type !== "private_key_jwt") {
      return c.json({ error: "Unauthorized" }, 401);
    }
    sp = found;
  } else if (bearerMatch?.[1]) {
    const tokenHash = await sha256Hex(bearerMatch[1]);
    sp = await findActiveSshServicePrincipalByTokenHash(c.env.DB, tokenHash);
  } else {
    return c.json({ error: "Client assertion or bearer token is required." }, 401);
  }

  if (!sp || sp.revoked_at || sp.owner_status !== "active") {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const spRl = await getIpCoordinator(c.env, `svc:${sp.id}`).checkRateLimit(
    "ssh_service_sign",
    30,
    600_000,
  );
  if (!spRl.allowed) {
    return c.json({ error: "Too many certificate signing requests for service principal." }, 429, {
      "Retry-After": String(spRl.retryAfterSeconds),
    });
  }

  const allowedCallerCidrs = parseJsonStringArray(sp.allowed_caller_cidrs_json);
  if (allowedCallerCidrs.length > 0 && !ipMatchesCidrs(callerIp, allowedCallerCidrs)) {
    return c.json({ error: "Caller IP address is not authorized for this service principal." }, 403);
  }

  if (sp.auth_type === "private_key_jwt") {
    if (!jwtAssertion || !sp.public_jwk_json) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    let pubJwk: ClientAssertionJwk;
    try {
      pubJwk = normalizeClientAssertionPublicJwk(JSON.parse(sp.public_jwk_json));
    } catch {
      return c.json({ error: "Service principal key configuration is invalid." }, 500);
    }
    const expectedAud = `${getExpectedOrigin(c.env)}/api/ssh/service/sign`;
    const verified = await verifyJwtClientAssertion(jwtAssertion, pubJwk, {
      issuer: sp.id,
      subject: sp.id,
      audience: expectedAud,
      maxLifetimeSeconds: 120,
    });
    if (!verified.valid || !verified.payload) {
      return c.json({ error: verified.error ?? "Invalid client assertion." }, 401);
    }
    const expectedPubHash = await sha256Base64Url(trimmedPubKey);
    if (
      typeof verified.payload.pubkey_sha256 !== "string" ||
      !(await constantTimeEqual(verified.payload.pubkey_sha256, expectedPubHash))
    ) {
      return c.json({ error: "Client assertion pubkey_sha256 mismatch." }, 401);
    }
    const jti = String(verified.payload.jti);
    const jtiHash = await sha256Hex(`${sp.id}:${jti}`);
    const coord = await getCodeCoordinator(c.env, jtiHash);
    const recorded = await coord.recordUniqueNonce("svc_jwt_jti", jtiHash, 300_000);
    if (!recorded) {
      return c.json({ error: "Client assertion jti replay detected." }, 401);
    }
  }

  const allowedPrincipals = parseJsonStringArray(sp.allowed_principals_json);
  if (allowedPrincipals.length === 0) {
    return c.json({ error: "Service principal has no allowed principals." }, 403);
  }
  const requested = parseRequestedPrincipals(body.principals);
  let principals: string[];
  if (requested && requested.length > 0) {
    const allowedSet = new Set(allowedPrincipals);
    for (const p of requested) {
      if (!allowedSet.has(p)) {
        return c.json({ error: `Principal not authorized for service principal: ${p}` }, 403);
      }
    }
    principals = Array.from(new Set(requested));
  } else {
    principals = allowedPrincipals;
  }

  const owner = await findUserById(c.env.DB, sp.owner_user_id);
  if (!owner || owner.status !== "active") {
    return c.json({ error: "Service principal owner account is inactive." }, 401);
  }
  const rawTtl =
    typeof body.ttlSeconds === "number" && Number.isFinite(body.ttlSeconds)
      ? Math.floor(body.ttlSeconds)
      : Math.min(600, sp.max_ttl_seconds);
  const clampedTtl = Math.min(Math.max(rawTtl, 60), sp.max_ttl_seconds);
  const runLabel =
    typeof body.runLabel === "string" && RUN_LABEL_RE.test(body.runLabel.trim())
      ? body.runLabel.trim()
      : undefined;

  const res = await issueSignedSshCertificate(c, {
    user: owner,
    groups: [],
    amr: [sp.auth_type],
    authTime: Math.floor(Date.now() / 1000),
    issuedVia: "service-principal",
    publicKey: trimmedPubKey,
    explicitPrincipals: principals,
    servicePrincipalId: sp.id,
    serviceName: sp.name,
    runLabel,
    ttlSeconds: clampedTtl,
    sourceAddressCidr: sp.cert_source_address ?? undefined,
    allowPty: sp.allow_pty === 1,
    allowUserRc: sp.allow_user_rc === 1,
    allowPortForwarding: sp.allow_port_forwarding === 1,
    allowAgentForwarding: sp.allow_agent_forwarding === 1,
    allowX11Forwarding: false,
    enforceFreshMfaForAdmin: false,
  });

  if (res.status === 200) {
    await touchSshServicePrincipalLastUsed(c.env.DB, sp.id, callerIp);
  }
  return c.json(res.body, res.status as 200, { "Cache-Control": "no-store" });
});

app.post("/api/ssh/agent/cert-exchange", async (c) => {
  const agentAuth = agentAuthByRequest.get(c.req.raw);
  if (!agentAuth) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  const body = await readJsonBody<{
    routerName?: string;
    targetUser?: string;
    clientIp?: string;
    clientVersion?: string;
    clientCertificate?: string;
    publicKey?: string;
  }>(c);

  const routerName = body?.routerName?.trim() ?? "";
  const targetUser = body?.targetUser?.trim() ?? "";
  const clientIp = (body?.clientIp?.trim() ?? "").slice(0, 64);
  const clientCertificate = body?.clientCertificate?.trim() ?? "";
  const publicKey = body?.publicKey?.trim() ?? "";

  if (!IDENT_RE.test(routerName)) {
    return c.json({ error: "Invalid routerName." }, 400);
  }
  if (!IDENT_RE.test(targetUser)) {
    return c.json({ error: "Invalid targetUser." }, 400);
  }
  if (!clientIp) {
    return c.json({ error: "clientIp is required." }, 400);
  }
  if (!clientCertificate || !publicKey) {
    return c.json({ error: "clientCertificate and publicKey are required." }, 400);
  }

  let effectiveRouterName = routerName;
  const rlKey = agentAuth.mode === "linked" ? `agent:${agentAuth.agent.id}` : `router:${routerName}`;
  if (agentAuth.mode === "linked") {
    effectiveRouterName = IDENT_RE.test(agentAuth.agent.hostname)
      ? agentAuth.agent.hostname
      : routerName;
    await touchSshAgentLastSeen(c.env.DB, agentAuth.agent.id, getClientIp(c));
  }
  const rl = await getIpCoordinator(c.env, rlKey).checkRateLimit(
    "ssh_agent_cert_exchange",
    120,
    60_000,
  );
  if (!rl.allowed) {
    return c.json({ error: "Rate limit exceeded." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }

  const caPubRaw = decodeBase64Raw(c.env.SSH_CA_ED25519_PUB_RAW_B64);
  const nowSeconds = Math.floor(Date.now() / 1000);
  let clientCert;
  try {
    clientCert = await parseAndVerifyOpenSshEd25519UserCert(clientCertificate, caPubRaw, nowSeconds);
  } catch (err) {
    return c.json(
      { error: err instanceof Error ? err.message : "Invalid client SSH certificate." },
      403,
    );
  }

  const sourceAddrOpt = clientCert.criticalOptions["source-address"];
  if (sourceAddrOpt) {
    const cidrs = sourceAddrOpt
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!ipMatchesCidrs(clientIp, cidrs)) {
      return c.json({ error: "Client IP does not match certificate source-address." }, 403);
    }
  }

  const parentSerial = Number(clientCert.serial);
  if (!Number.isSafeInteger(parentSerial) || parentSerial <= 0) {
    return c.json({ error: "Invalid certificate serial." }, 403);
  }
  const auditRow = await findSshCertBySerial(c.env.DB, parentSerial);
  if (!auditRow) {
    return c.json({ error: "Unknown certificate serial." }, 403);
  }
  if (auditRow.revoked_at) {
    return c.json({ error: "Certificate has been revoked." }, 403);
  }
  const owner = await findUserById(c.env.DB, auditRow.user_id);
  if (!owner || owner.status !== "active") {
    return c.json({ error: "Certificate owner account is inactive." }, 403);
  }

  let serviceName: string | undefined;
  if (auditRow.service_principal_id) {
    const sp = await findSshServicePrincipalById(c.env.DB, auditRow.service_principal_id);
    if (!sp || sp.revoked_at || sp.owner_status !== "active") {
      return c.json({ error: "Service principal has been revoked." }, 403);
    }
    serviceName = sp.name;
  }

  let linkedIsOwner = false;
  let linkedAllowGroupRoot = false;
  let linkedAllowedUsers: string[] | undefined;
  let ownerIsAdmin = false;
  if (agentAuth.mode === "linked") {
    const linkedAuthz = await authorizeUserForLinkedAgent(c.env.DB, owner.id, agentAuth.agent.id);
    if (!linkedAuthz.ok) {
      return c.json({ error: linkedAuthz.error }, linkedAuthz.status);
    }
    linkedIsOwner = linkedAuthz.isOwner;
    linkedAllowGroupRoot = linkedAuthz.agent.allow_group_root === 1;
    linkedAllowedUsers = parseAllowedUsersCsv(linkedAuthz.agent.allowed_users_csv);
    if (!auditRow.service_principal_id) {
      const ownerGroups = await getUserGroups(c.env.DB, owner.id);
      ownerIsAdmin = ownerGroups.includes("admins");
    }
  }

  const authz = resolveCertExchangePrincipals({
    clientPrincipals: clientCert.principals,
    targetUser,
    agentMode: agentAuth.mode,
    linkedAgentId: agentAuth.mode === "linked" ? agentAuth.agent.id : undefined,
    linkedAllowedUsers,
    linkedIsOwner,
    linkedAllowGroupRoot,
    isServicePrincipal: Boolean(auditRow.service_principal_id),
    ownerIsAdmin,
  });
  if (!authz.ok) {
    return c.json({ error: authz.error }, 403);
  }

  const parentValidBefore = Number(clientCert.validBefore);
  const upstreamValidBefore = Math.min(nowSeconds + SSH_AGENT_CERT_TTL_SECONDS, parentValidBefore);
  if (upstreamValidBefore <= nowSeconds) {
    return c.json({ error: "Certificate has expired." }, 403);
  }
  const upstreamTtl = Math.min(SSH_AGENT_CERT_TTL_SECONDS, Math.max(60, upstreamValidBefore - nowSeconds));
  const extSet = new Set(clientCert.extensions);

  const res = await issueSignedSshCertificate(c, {
    user: owner,
    groups: [],
    amr: parseJsonStringArray(auditRow.amr_json),
    authTime: nowSeconds,
    issuedVia: "agent-cert-exchange",
    publicKey,
    explicitPrincipals: authz.principals,
    agentId: agentAuth.mode === "linked" ? agentAuth.agent.id : undefined,
    servicePrincipalId: auditRow.service_principal_id ?? null,
    serviceName,
    parentSerial,
    routerName: effectiveRouterName,
    sshClientIp: clientIp,
    sourceAddressCidr: "127.0.0.1/32,::1/128",
    ttlSeconds: upstreamTtl,
    maxValidBefore: upstreamValidBefore,
    allowPty: extSet.has("permit-pty"),
    allowUserRc: extSet.has("permit-user-rc"),
    allowPortForwarding: extSet.has("permit-port-forwarding"),
    allowAgentForwarding: extSet.has("permit-agent-forwarding"),
    allowX11Forwarding: extSet.has("permit-X11-forwarding"),
    enforceFreshMfaForAdmin: false,
  });

  if (res.status !== 200) {
    return c.json(res.body, res.status as 200, { "Cache-Control": "no-store" });
  }
  return c.json(
    {
      ...res.body,
      parentSerial,
    },
    200,
    { "Cache-Control": "no-store" },
  );
});

app.post("/api/ssh/sign", async (c) => {
  const auth = await resolveBearerAccessToken(c.env, c.req.header("authorization") ?? null);
  if (!auth) {
    return c.json({ error: "Invalid or expired access token." }, 401);
  }
  const scopes = auth.token.scope.split(/\s+/).filter(Boolean);
  if (!scopes.includes("ssh:sign")) {
    return c.json({ error: "Access token missing required ssh:sign scope." }, 403);
  }
  if (auth.amr.includes("otc") || !hasMfaAmr(auth.amr)) {
    return c.json(
      {
        error:
          "SSH certificate signing requires an MFA-authenticated token (one-time codes are not permitted).",
      },
      403,
    );
  }
  const rl = await getUserCoordinator(c.env, auth.user.id).checkRateLimit("ssh_sign", 20, 300_000);
  if (!rl.allowed) {
    return c.json({ error: "Too many certificate signing requests." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    publicKey?: string;
    principals?: string[] | string;
    ttlSeconds?: number;
  }>(c);
  if (!body?.publicKey) {
    return c.json({ error: "publicKey is required." }, 400);
  }
  const res = await issueSignedSshCertificate(c, {
    user: auth.user,
    groups: auth.groups,
    amr: auth.amr,
    authTime: auth.token.auth_time ?? 0,
    issuedVia: "device-cli",
    publicKey: body.publicKey,
    requestedPrincipals: parseRequestedPrincipals(body.principals),
    ttlSeconds: body.ttlSeconds,
    enforceFreshMfaForAdmin: true,
  });
  return c.json(res.body, res.status as 200);
});

app.get("/api/account/ssh/agents", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH agent management is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }
  const [groupRows, ownedRows, sharedRows] = await Promise.all([
    getUserGroupsWithDetails(c.env.DB, user.id),
    listUserOwnedSshAgents(c.env.DB, user.id),
    listGroupSharedSshAgentsForUser(c.env.DB, user.id),
  ]);
  return c.json({
    groups: toGroupSummaries(groupRows),
    owned: ownedRows.map(toSshAgentSummary),
    shared: sharedRows.map(toSshAgentSummary),
  });
});

app.post("/api/account/ssh/agents/update", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH agent management is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }
  const reauthResp = requireFreshMfaForAccountAction(c, ssoSession, "sso");
  if (reauthResp) return reauthResp;

  const body = await readJsonBody<{
    agentId?: string;
    name?: string;
    allowedUsers?: string[] | string;
    allowedGroupId?: string | null;
    allowGroupRoot?: boolean;
  }>(c);
  const agentId = body?.agentId?.trim() ?? "";
  if (!agentId) {
    return c.json({ error: "agentId is required." }, 400);
  }

  const existing = await findSshAgentDetailById(c.env.DB, agentId);
  if (!existing || existing.revoked_at || existing.owner_user_id !== user.id) {
    return c.json({ error: "SSH agent not found." }, 404);
  }

  const nextName = (body?.name !== undefined ? body.name.trim() : existing.name).slice(0, 64);
  if (!nextName) {
    return c.json({ error: "Agent display name must not be empty." }, 400);
  }

  const existingUsers = parseAllowedUsersCsv(existing.allowed_users_csv);
  const allowedParsed = normalizeAllowedUsersInput(
    body?.allowedUsers !== undefined ? body.allowedUsers : existingUsers,
    existingUsers.length > 0 ? existingUsers : ["root", "ubuntu"],
  );
  if (!allowedParsed.ok) {
    return c.json({ error: allowedParsed.error }, 400);
  }

  let nextGroupId = existing.allowed_group_id;
  let nextGroupName = existing.allowed_group_name;
  if (body?.allowedGroupId !== undefined) {
    const rawGroupId =
      typeof body.allowedGroupId === "string" ? body.allowedGroupId.trim() : "";
    if (!rawGroupId) {
      nextGroupId = null;
      nextGroupName = null;
    } else {
      const memberGroup = await userBelongsToGroupId(c.env.DB, user.id, rawGroupId);
      if (!memberGroup) {
        return c.json(
          { error: "You can only grant access to an identity group that you belong to." },
          403,
        );
      }
      nextGroupId = memberGroup.id;
      nextGroupName = memberGroup.name;
    }
  }

  const nextAllowGroupRoot = nextGroupId
    ? body?.allowGroupRoot !== undefined
      ? body.allowGroupRoot === true
      : existing.allow_group_root === 1
    : false;

  const updated = await updateUserSshAgent(c.env.DB, {
    id: agentId,
    ownerUserId: user.id,
    name: nextName,
    allowedUsersCsv: allowedParsed.csv,
    allowedGroupId: nextGroupId,
    allowGroupRoot: nextAllowGroupRoot,
  });
  if (!updated) {
    return c.json({ error: "SSH agent not found or already revoked." }, 404);
  }

  await writeAuditLog(c.env.DB, {
    eventType: "ssh.agent_updated",
    userId: user.id,
    actor: user.email,
    ipAddress: getClientIp(c),
    metadata: {
      agentId,
      name: nextName,
      allowedUsers: allowedParsed.users,
      allowedGroupId: nextGroupId,
      allowedGroupName: nextGroupName,
      allowGroupRoot: nextAllowGroupRoot,
    },
  });

  const refreshed = await findSshAgentDetailById(c.env.DB, agentId);
  return c.json({
    ok: true,
    agent: refreshed ? toSshAgentSummary(refreshed) : null,
  });
});

app.post("/api/account/ssh/agents/revoke", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH agent management is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }

  const body = await readJsonBody<{ agentId?: string }>(c);
  const agentId = body?.agentId?.trim() ?? "";
  if (!agentId) {
    return c.json({ error: "agentId is required." }, 400);
  }

  const ok = await revokeUserSshAgent(c.env.DB, { id: agentId, ownerUserId: user.id });
  if (!ok) {
    return c.json({ error: "SSH agent not found or already revoked." }, 404);
  }

  await writeAuditLog(c.env.DB, {
    eventType: "ssh.agent_revoked",
    userId: user.id,
    actor: user.email,
    ipAddress: getClientIp(c),
    metadata: { agentId },
  });

  return c.json({ ok: true, agentId });
});

app.post("/api/account/ssh/sign", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH certificate signing is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }
  const rl = await getUserCoordinator(c.env, user.id).checkRateLimit("ssh_sign", 20, 300_000);
  if (!rl.allowed) {
    return c.json({ error: "Too many certificate signing requests." }, 429, {
      "Retry-After": String(rl.retryAfterSeconds),
    });
  }
  const body = await readJsonBody<{
    publicKey?: string;
    principals?: string[] | string;
    ttlSeconds?: number;
  }>(c);
  if (!body?.publicKey) {
    return c.json({ error: "publicKey is required." }, 400);
  }
  const groups = await getUserGroups(c.env.DB, user.id);
  const res = await issueSignedSshCertificate(c, {
    user,
    groups,
    amr: parseJsonStringArray(ssoSession.amr_json),
    authTime: ssoSession.auth_time,
    issuedVia: "portal",
    publicKey: body.publicKey,
    requestedPrincipals: parseRequestedPrincipals(body.principals),
    ttlSeconds: body.ttlSeconds,
    enforceFreshMfaForAdmin: true,
  });
  return c.json(res.body, res.status as 200);
});

app.get("/api/account/ssh/service-principals", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH service principal management is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }
  const rows = await listSshServicePrincipals(c.env.DB, { ownerUserId: user.id });
  return c.json({ servicePrincipals: rows.map(toServicePrincipalSummary) });
});

app.post("/api/account/ssh/service-principals/revoke", async (c) => {
  const ssoSession = await getSessionFromCookie(c, COOKIE_SSO, "sso");
  if (!ssoSession) {
    return c.json({ error: "Active SSO session required." }, 401);
  }
  if (!isTrustedSsoSession(ssoSession)) {
    return c.json(
      { error: "SSH service principal management is disabled on temporary untrusted-device sessions." },
      403,
    );
  }
  const user = await findUserById(c.env.DB, ssoSession.user_id);
  if (!user || user.status !== "active") {
    return c.json({ error: "Account is inactive." }, 401);
  }
  const body = await readJsonBody<{ id?: string }>(c);
  const id = body?.id?.trim() ?? "";
  if (!id) {
    return c.json({ error: "id is required." }, 400);
  }
  const ok = await revokeSshServicePrincipal(c.env.DB, { id, ownerUserId: user.id });
  if (!ok) {
    return c.json({ error: "Service principal not found or already revoked." }, 404);
  }
  await writeAuditLog(c.env.DB, {
    eventType: "ssh.service_principal_revoked",
    userId: user.id,
    actor: user.email,
    ipAddress: getClientIp(c),
    metadata: { servicePrincipalId: id },
  });
  return c.json({ ok: true, id });
});

// Admin SSH CA endpoints
app.get("/api/admin/ssh/service-principals", async (c) => {
  const ownerUserId = c.req.query("ownerUserId")?.trim() || undefined;
  const rows = await listSshServicePrincipals(c.env.DB, { ownerUserId });
  return c.json({ servicePrincipals: rows.map(toServicePrincipalSummary) });
});

app.post("/api/admin/ssh/service-principals", async (c) => {
  const body = await readJsonBody<{
    name?: string;
    email?: string;
    userId?: string;
    authType?: "private_key_jwt" | "bearer_token";
    publicJwk?: unknown;
    allowedPrincipals?: string[] | string;
    maxTtlSeconds?: number;
    allowedCallerCidrs?: string[] | string;
    certSourceAddress?: string | null;
    allowPty?: boolean;
    allowPortForwarding?: boolean;
    allowAgentForwarding?: boolean;
    allowUserRc?: boolean;
  }>(c);

  const name = body?.name?.trim() ?? "";
  if (!SERVICE_PRINCIPAL_NAME_RE.test(name)) {
    return c.json(
      { error: "name must be 3-64 characters matching [a-zA-Z0-9._-]." },
      400,
    );
  }
  const existingName = await findSshServicePrincipalByName(c.env.DB, name);
  if (existingName) {
    return c.json({ error: `Service principal "${name}" already exists.` }, 409);
  }

  let owner: UserRow | null = null;
  if (body?.userId) {
    owner = await findUserById(c.env.DB, body.userId);
  } else if (body?.email) {
    owner = await findUserByIdentifier(c.env.DB, body.email);
  }
  if (!owner || owner.status !== "active") {
    return c.json({ error: "Active owner user not found." }, 404);
  }

  const authType = body?.authType ?? "private_key_jwt";
  if (authType !== "private_key_jwt" && authType !== "bearer_token") {
    return c.json({ error: "authType must be private_key_jwt or bearer_token." }, 400);
  }

  let publicJwkJson: string | null = null;
  let rawBearerToken: string | null = null;
  let tokenHash: string | null = null;
  let tokenPrefix: string | null = null;
  if (authType === "private_key_jwt") {
    try {
      const normalized = normalizeClientAssertionPublicJwk(body?.publicJwk);
      publicJwkJson = JSON.stringify(normalized);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : "Invalid publicJwk." },
        400,
      );
    }
  } else {
    rawBearerToken = `bhs_${randomToken(32)}`;
    tokenHash = await sha256Hex(rawBearerToken);
    tokenPrefix = rawBearerToken.slice(0, 10);
  }

  const parsedPrincipals = parseRequestedPrincipals(body?.allowedPrincipals) ?? [];
  const allowedPrincipals = Array.from(new Set(parsedPrincipals));
  if (allowedPrincipals.length === 0) {
    return c.json({ error: "At least one allowed principal is required." }, 400);
  }
  for (const p of allowedPrincipals) {
    if (!SERVICE_PRINCIPAL_ENTRY_RE.test(p) || p.startsWith("bh-agent.")) {
      return c.json({ error: `Invalid or reserved principal: ${p}` }, 400);
    }
  }

  const rawMaxTtl =
    typeof body?.maxTtlSeconds === "number" && Number.isFinite(body.maxTtlSeconds)
      ? Math.floor(body.maxTtlSeconds)
      : 900;
  const maxTtlSeconds = Math.min(Math.max(rawMaxTtl, 60), 3600);

  const callerCidrs = parseRequestedPrincipals(body?.allowedCallerCidrs) ?? [];
  for (const cidr of callerCidrs) {
    if (!isValidCidr(cidr)) {
      return c.json({ error: `Invalid caller CIDR: ${cidr}` }, 400);
    }
  }

  let certSourceAddress: string | null = null;
  if (typeof body?.certSourceAddress === "string" && body.certSourceAddress.trim().length > 0) {
    const parts = body.certSourceAddress
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const cidr of parts) {
      if (!isValidCidr(cidr)) {
        return c.json({ error: `Invalid certSourceAddress CIDR: ${cidr}` }, 400);
      }
    }
    certSourceAddress = parts.join(",");
  }

  const id = `svc_${generateSshAgentId()}`;
  await createSshServicePrincipal(c.env.DB, {
    id,
    name,
    ownerUserId: owner.id,
    authType,
    publicJwkJson,
    tokenHash,
    tokenPrefix,
    allowedPrincipals,
    maxTtlSeconds,
    allowedCallerCidrs: callerCidrs,
    certSourceAddress,
    allowPty: body?.allowPty === true,
    allowPortForwarding: body?.allowPortForwarding === true,
    allowAgentForwarding: body?.allowAgentForwarding === true,
    allowUserRc: body?.allowUserRc === true,
  });

  await writeAuditLog(c.env.DB, {
    eventType: "admin.ssh_service_principal_created",
    userId: owner.id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { id, name, authType, allowedPrincipals, maxTtlSeconds, callerCidrs },
  });

  const created = await findSshServicePrincipalById(c.env.DB, id);
  return c.json(
    {
      servicePrincipal: created ? toServicePrincipalSummary(created) : { id, name },
      ...(rawBearerToken ? { bearerToken: rawBearerToken } : {}),
    },
    201,
    { "Cache-Control": "no-store" },
  );
});

app.post("/api/admin/ssh/service-principals/revoke", async (c) => {
  const body = await readJsonBody<{ id?: string; name?: string }>(c);
  const rawId = body?.id?.trim() ?? "";
  const rawName = body?.name?.trim() ?? "";
  if (!rawId && !rawName) {
    return c.json({ error: "id or name is required." }, 400);
  }
  const existing = rawId
    ? await findSshServicePrincipalById(c.env.DB, rawId)
    : await findSshServicePrincipalByName(c.env.DB, rawName);
  if (!existing) {
    return c.json({ error: "Service principal not found." }, 404);
  }
  const ok = await revokeSshServicePrincipal(c.env.DB, { id: existing.id });
  if (!ok) {
    return c.json({ ok: true, id: existing.id, name: existing.name, alreadyRevoked: true, revokedAt: existing.revoked_at });
  }
  await writeAuditLog(c.env.DB, {
    eventType: "admin.ssh_service_principal_revoked",
    userId: existing.owner_user_id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { id: existing.id, name: existing.name },
  });
  return c.json({ ok: true, id: existing.id, name: existing.name });
});

app.get("/api/admin/ssh/certs", async (c) => {
  const userId = c.req.query("userId")?.trim() || undefined;
  const activeOnly = c.req.query("activeOnly") === "true";
  const limitRaw = c.req.query("limit");
  const limit = limitRaw ? Number(limitRaw) : 100;
  const rows = await listSshCertAudits(c.env.DB, { userId, activeOnly, limit });
  return c.json({
    certs: rows.map((r) => ({
      serial: Number(r.serial),
      userId: r.user_id,
      keyId: r.key_id,
      principals: parseJsonStringArray(r.principals_json),
      fingerprint: r.pubkey_fingerprint,
      amr: parseJsonStringArray(r.amr_json),
      issuedVia: r.issued_via,
      servicePrincipalId: r.service_principal_id ?? null,
      ipAddress: r.ip_address,
      validAfter: r.valid_after,
      validBefore: r.valid_before,
      revokedAt: r.revoked_at,
      revokeReason: r.revoke_reason,
      createdAt: r.created_at,
    })),
  });
});

app.post("/api/admin/ssh/revoke", async (c) => {
  const body = await readJsonBody<{ serial?: number; reason?: string }>(c);
  const serial = Number(body?.serial);
  if (!Number.isInteger(serial) || serial <= 0) {
    return c.json({ error: "Valid positive integer serial is required." }, 400);
  }
  const existing = await findSshCertBySerial(c.env.DB, serial);
  if (!existing) {
    return c.json({ error: "Certificate serial not found." }, 404);
  }
  const reason = body?.reason?.trim() || "revoked_by_admin";
  const result = await revokeSshCertBySerial(c.env.DB, serial, reason);
  if (!result.ok) {
    return c.json({ ok: true, serial, alreadyRevoked: true, revokedAt: existing.revoked_at });
  }
  await writeAuditLog(c.env.DB, {
    eventType: "admin.ssh_cert_revoked",
    userId: existing.user_id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { serial, reason },
  });
  return c.json({ ok: true, serial, revokedAt: result.revokedAt });
});

app.post("/api/admin/ssh/mint", async (c) => {
  const body = await readJsonBody<{
    email?: string;
    userId?: string;
    publicKey?: string;
    principals?: string[] | string;
    ttlSeconds?: number;
  }>(c);
  if (!body?.publicKey) {
    return c.json({ error: "publicKey is required." }, 400);
  }
  let user: UserRow | null = null;
  if (body.userId) {
    user = await findUserById(c.env.DB, body.userId);
  } else if (body.email) {
    user = await findUserByIdentifier(c.env.DB, body.email);
  }
  if (!user || user.status !== "active") {
    return c.json({ error: "Active user not found." }, 404);
  }
  const groups = await getUserGroups(c.env.DB, user.id);
  const res = await issueSignedSshCertificate(c, {
    user,
    groups,
    amr: ["admin"],
    authTime: Math.floor(Date.now() / 1000),
    issuedVia: "admin-api",
    publicKey: body.publicKey,
    requestedPrincipals: parseRequestedPrincipals(body.principals),
    ttlSeconds: body.ttlSeconds,
    enforceFreshMfaForAdmin: false,
  });
  return c.json(res.body, res.status as 200);
});

// Admin OTC endpoints
app.get("/api/admin/otc", async (c) => {
  const userId = c.req.query("userId")?.trim() || undefined;
  const limitRaw = c.req.query("limit");
  const limit = limitRaw ? Number(limitRaw) : 50;
  const rows = await listOneTimeCodesAdmin(c.env.DB, { userId, limit });
  return c.json({
    oneTimeCodes: toOtcSummaries(rows).map((item, idx) => ({
      ...item,
      userId: rows[idx]?.user_id ?? null,
    })),
  });
});

app.post("/api/admin/otc", async (c) => {
  const body = await readJsonBody<{
    email?: string;
    userId?: string;
    label?: string;
    codeTtlSeconds?: number;
    sessionTtlSeconds?: number;
  }>(c);
  let user: UserRow | null = null;
  if (body?.userId) {
    user = await findUserById(c.env.DB, body.userId);
  } else if (body?.email) {
    user = await findUserByIdentifier(c.env.DB, body.email);
  }
  if (!user || user.status !== "active") {
    return c.json({ error: "Active user not found." }, 404);
  }
  const label = typeof body?.label === "string" ? body.label.trim().slice(0, 64) : "";
  const codeTtlSeconds = clampOtcCodeTtl(body?.codeTtlSeconds);
  const sessionTtlSeconds = clampOtcSessionTtl(body?.sessionTtlSeconds);
  const code = generateOneTimeCode();
  const normalized = normalizeOneTimeCode(code);
  const codeHash = await sha256Hex(normalized);
  const codePrefix = normalized.slice(0, 4);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const expiresAt = nowSeconds + codeTtlSeconds;

  const created = await createOneTimeCode(c.env.DB, {
    codeHash,
    codePrefix,
    userId: user.id,
    label,
    codeTtlSeconds,
    sessionTtlSeconds,
    expiresAt,
    createdBySessionId: null,
    createdByIp: getClientIp(c),
  });
  const origin = getExpectedOrigin(c.env);
  const quickLoginUrl = `${origin}/login?tab=otc#otc=${encodeURIComponent(code)}`;

  await writeAuditLog(c.env.DB, {
    eventType: "admin.otc_created",
    userId: user.id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: {
      otcId: created.id,
      codePrefix,
      label,
      codeTtlSeconds,
      sessionTtlSeconds,
      expiresAt,
    },
  });

  return c.json(
    {
      otcId: created.id,
      userId: user.id,
      email: user.email,
      code,
      codePrefix,
      label,
      quickLoginUrl,
      codeTtlSeconds,
      sessionTtlSeconds,
      expiresAt,
    },
    201,
  );
});

app.post("/api/admin/otc/revoke", async (c) => {
  const body = await readJsonBody<{ otcId?: string }>(c);
  const otcId = body?.otcId?.trim() ?? "";
  if (!otcId) {
    return c.json({ error: "otcId is required." }, 400);
  }
  const result = await revokeOneTimeCode(c.env.DB, { id: otcId });
  if (!result.ok || !result.row) {
    return c.json({ error: "One-time code not found." }, 404);
  }
  await writeAuditLog(c.env.DB, {
    eventType: "admin.otc_revoked",
    userId: result.row.user_id,
    actor: "admin-api",
    ipAddress: getClientIp(c),
    metadata: { otcId, deletedSession: result.deletedSession },
  });
  return c.json({ ok: true, otcId, deletedSession: result.deletedSession });
});

app.notFound((c) => {
  if (c.req.path.startsWith("/api/") || c.req.path.startsWith("/oauth2/")) {
    return c.json({ error: "Not found" }, 404);
  }
  return errorHtml(c, 404, "Page Not Found", "The requested resource could not be found.");
});

app.onError((err, c) => {
  if (err instanceof PayloadTooLargeError) {
    return c.json({ error: "Request body too large." }, 413);
  }
  console.error("Unhandled worker error:", err instanceof Error ? err.message : "unknown");
  if (c.req.path.startsWith("/api/") || c.req.path.startsWith("/oauth2/")) {
    return c.json({ error: "Internal server error" }, 500);
  }
  return errorHtml(c, 500, "Internal Server Error", "An unexpected error occurred.");
});

export default {
  fetch: app.fetch,
};
