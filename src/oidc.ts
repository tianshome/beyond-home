import {
  constantTimeEqual,
  normalizePublicJwk,
  parseBasicAuth,
  parseJwk,
  randomToken,
  sha256Hex,
  signJwtEs256,
  verifyPkceS256,
} from "./crypto.ts";
import {
  consumeApprovedDeviceCode,
  createDeviceCode,
  findActiveAccessToken,
  findDeviceCodeByDeviceHash,
  findOidcClient,
  findUserById,
  getCodeCoordinator,
  getUserGroups,
  parseJsonStringArray,
  storeAccessToken,
  updateDeviceCodePollTime,
  writeAuditLog,
} from "./db.ts";
import { encodeDeviceCode, generateDeviceUserCode, normalizeUserCode } from "./ssh-ca.ts";
import type { AccessTokenRow, AuthCodePayload, Env, OidcClientRow, SessionRow, UserRow } from "./types.ts";

export const SUPPORTED_OIDC_SCOPES = ["openid", "email", "profile", "groups", "ssh:sign"] as const;
export const DEFAULT_CLIENT_ALLOWED_SCOPES = ["openid", "email", "profile", "groups"] as const;
const SUPPORTED_SCOPE_SET = new Set<string>(SUPPORTED_OIDC_SCOPES);

export function resolveClientAllowedScopes(client: OidcClientRow): Set<string> {
  const parsed = parseJsonStringArray(client.allowed_scopes_json);
  const source = parsed.length > 0 ? parsed : DEFAULT_CLIENT_ALLOWED_SCOPES;
  const out = new Set<string>();
  for (const scope of source) {
    if (SUPPORTED_SCOPE_SET.has(scope)) {
      out.add(scope);
    }
  }
  return out;
}

export const AUTH_CODE_TTL_MS = 60_000;
export const ID_TOKEN_TTL_SECONDS = 3600;
export const ACCESS_TOKEN_TTL_SECONDS = 3600;
export const DEVICE_CODE_TTL_SECONDS = 300;
export const DEVICE_CODE_INTERVAL_SECONDS = 5;
export const DEVICE_ACCESS_TOKEN_TTL_SECONDS = 600;
export const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

export function buildOpenIdConfiguration(issuerUrl: string) {
  const issuer = issuerUrl.replace(/\/+$/g, "");
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    device_authorization_endpoint: `${issuer}/oauth2/device_authorization`,
    token_endpoint: `${issuer}/oauth2/token`,
    userinfo_endpoint: `${issuer}/oauth2/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", DEVICE_GRANT_TYPE],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["ES256"],
    scopes_supported: ["openid", "email", "profile", "groups", "ssh:sign"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    code_challenge_methods_supported: ["S256"],
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
      "email",
      "email_verified",
      "name",
      "preferred_username",
      "groups",
      "amr",
      "otc",
    ],
  };
}

export function buildJwksDocument(publicJwkJson: string) {
  const publicJwk = normalizePublicJwk(parseJwk(publicJwkJson));
  return { keys: [publicJwk] };
}

export interface AuthorizeValidationResult {
  ok: true;
  clientId: string;
  clientName: string;
  redirectUri: string;
  scope: string;
  state: string | null;
  nonce: string | null;
  prompt: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
}

export interface AuthorizeValidationError {
  ok: false;
  status: 400;
  error: string;
  description: string;
  safeRedirectUrl?: string;
}

export async function validateAuthorizeRequest(
  env: Env,
  searchParams: URLSearchParams,
): Promise<AuthorizeValidationResult | AuthorizeValidationError> {
  const clientId = searchParams.get("client_id")?.trim() ?? "";
  const redirectUri = searchParams.get("redirect_uri")?.trim() ?? "";
  const responseType = searchParams.get("response_type")?.trim() ?? "";
  const scope = searchParams.get("scope")?.trim() ?? "";
  const state = searchParams.get("state");
  const nonce = searchParams.get("nonce");
  const prompt = searchParams.get("prompt");
  const codeChallenge = searchParams.get("code_challenge");
  const codeChallengeMethod = searchParams.get("code_challenge_method");

  if (!clientId || !redirectUri) {
    return {
      ok: false,
      status: 400,
      error: "invalid_request",
      description: "Missing required client_id or redirect_uri parameter.",
    };
  }

  const client = await findOidcClient(env.DB, clientId);
  if (!client) {
    return {
      ok: false,
      status: 400,
      error: "invalid_client",
      description: "Unknown OIDC client_id.",
    };
  }

  const allowedUris = parseJsonStringArray(client.redirect_uris_json);
  if (!allowedUris.includes(redirectUri)) {
    return {
      ok: false,
      status: 400,
      error: "invalid_redirect_uri",
      description: "The requested redirect_uri is not registered for this client.",
    };
  }

  const makeRedirectError = (error: string, description: string): AuthorizeValidationError => {
    const u = new URL(redirectUri);
    u.searchParams.set("error", error);
    u.searchParams.set("error_description", description);
    if (state !== null) u.searchParams.set("state", state);
    return { ok: false, status: 400, error, description, safeRedirectUrl: u.toString() };
  };

  if (responseType !== "code") {
    return makeRedirectError("unsupported_response_type", "Only response_type=code is supported.");
  }

  const scopes = Array.from(new Set(scope.split(/\s+/).filter(Boolean)));
  if (!scopes.includes("openid")) {
    return makeRedirectError("invalid_scope", "The scope parameter must include openid.");
  }
  if (scopes.includes("ssh:sign")) {
    return makeRedirectError(
      "invalid_scope",
      "The ssh:sign scope requires the RFC 8628 device authorization flow.",
    );
  }
  const clientAllowed = resolveClientAllowedScopes(client);
  if (scopes.some((s) => !SUPPORTED_SCOPE_SET.has(s) || !clientAllowed.has(s))) {
    return makeRedirectError(
      "invalid_scope",
      "One or more requested scopes are not allowed for this client.",
    );
  }

  const requiresPkce = client.require_pkce === 1;
  if (requiresPkce && !codeChallenge) {
    return makeRedirectError("invalid_request", "PKCE code_challenge is required for this client.");
  }
  if (codeChallenge) {
    const method = codeChallengeMethod ?? "";
    if (method !== "S256") {
      return makeRedirectError(
        "invalid_request",
        "Only code_challenge_method=S256 is supported.",
      );
    }
    if (!/^[A-Za-z0-9\-_]{43,128}$/.test(codeChallenge)) {
      return makeRedirectError("invalid_request", "Invalid PKCE code_challenge format.");
    }
  }

  return {
    ok: true,
    clientId: client.client_id,
    clientName: client.name,
    redirectUri,
    scope: scopes.join(" "),
    state,
    nonce,
    prompt,
    codeChallenge: codeChallenge ?? null,
    codeChallengeMethod: codeChallenge ? "S256" : null,
  };
}

export async function issueAuthorizationCode(
  env: Env,
  req: AuthorizeValidationResult,
  session: SessionRow,
): Promise<string> {
  const code = randomToken(32);
  const codeHash = await sha256Hex(code);
  const payload: AuthCodePayload = {
    userId: session.user_id,
    clientId: req.clientId,
    redirectUri: req.redirectUri,
    scope: req.scope,
    nonce: req.nonce,
    codeChallenge: req.codeChallenge,
    codeChallengeMethod: req.codeChallengeMethod,
    authTime: session.auth_time,
    amr: parseJsonStringArray(session.amr_json),
    createdAt: Date.now(),
    sessionExpiresAt: session.expires_at,
  };
  const stub = await getCodeCoordinator(env, codeHash);
  await stub.storeAuthCode(codeHash, JSON.stringify(payload), AUTH_CODE_TTL_MS);

  const redirectUrl = new URL(req.redirectUri);
  redirectUrl.searchParams.set("code", code);
  if (req.state !== null) {
    redirectUrl.searchParams.set("state", req.state);
  }
  return redirectUrl.toString();
}

export interface TokenEndpointResult {
  status: number;
  body: Record<string, unknown>;
  headers?: Record<string, string>;
}

export async function handleTokenExchange(
  env: Env,
  authorizationHeader: string | null,
  form: URLSearchParams,
  ipAddress: string | null,
): Promise<TokenEndpointResult> {
  const baseHeaders = {
    "Cache-Control": "no-store",
    Pragma: "no-cache",
  };

  const grantType = form.get("grant_type");
  if (grantType === DEVICE_GRANT_TYPE) {
    return handleDeviceTokenExchange(env, authorizationHeader, form, ipAddress);
  }

  const basic = parseBasicAuth(authorizationHeader);
  const postClientId = form.get("client_id");
  const postClientSecret = form.get("client_secret");

  if (authorizationHeader && !basic) {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Malformed Basic authorization header." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Basic realm="oauth2"' },
    };
  }
  if (basic && (postClientId !== null || postClientSecret !== null)) {
    return {
      status: 400,
      body: {
        error: "invalid_request",
        error_description: "Multiple client authentication methods provided.",
      },
      headers: baseHeaders,
    };
  }

  const clientId = (basic?.clientId ?? postClientId ?? "").trim();
  const clientSecret = basic?.clientSecret ?? postClientSecret ?? "";
  if (!clientId || !clientSecret) {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Client authentication required." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Basic realm="oauth2"' },
    };
  }

  const client = await findOidcClient(env.DB, clientId);
  const candidateSecretHash = await sha256Hex(clientSecret);
  const secretOk = client
    ? await constantTimeEqual(candidateSecretHash, client.client_secret_hash)
    : await constantTimeEqual(candidateSecretHash, "0".repeat(64));
  if (!client || !secretOk) {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Invalid client credentials." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Basic realm="oauth2"' },
    };
  }

  const grantTypeAuth = form.get("grant_type");
  if (grantTypeAuth !== "authorization_code") {
    return {
      status: 400,
      body: {
        error: "unsupported_grant_type",
        error_description: "Only authorization_code and device_code grant types are supported.",
      },
      headers: baseHeaders,
    };
  }

  const code = form.get("code")?.trim() ?? "";
  const redirectUri = form.get("redirect_uri")?.trim() ?? "";
  const codeVerifier = form.get("code_verifier")?.trim() ?? "";
  if (!code || !redirectUri) {
    return {
      status: 400,
      body: { error: "invalid_request", error_description: "Missing code or redirect_uri." },
      headers: baseHeaders,
    };
  }

  const codeHash = await sha256Hex(code);
  const stub = await getCodeCoordinator(env, codeHash);
  const rawPayload = await stub.consumeAuthCode(codeHash);
  if (!rawPayload) {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "Authorization code invalid or expired." },
      headers: baseHeaders,
    };
  }

  let payload: AuthCodePayload;
  try {
    payload = JSON.parse(rawPayload) as AuthCodePayload;
  } catch {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "Corrupt authorization code state." },
      headers: baseHeaders,
    };
  }

  if (payload.clientId !== client.client_id || payload.redirectUri !== redirectUri) {
    return {
      status: 400,
      body: {
        error: "invalid_grant",
        error_description: "Authorization code client_id or redirect_uri mismatch.",
      },
      headers: baseHeaders,
    };
  }

  if (payload.codeChallenge || client.require_pkce === 1) {
    if (!payload.codeChallenge || payload.codeChallengeMethod !== "S256" || !codeVerifier) {
      return {
        status: 400,
        body: { error: "invalid_grant", error_description: "Missing PKCE code_verifier." },
        headers: baseHeaders,
      };
    }
    const pkceOk = await verifyPkceS256(codeVerifier, payload.codeChallenge);
    if (!pkceOk) {
      return {
        status: 400,
        body: { error: "invalid_grant", error_description: "PKCE code_verifier verification failed." },
        headers: baseHeaders,
      };
    }
  }

  const user = await findUserById(env.DB, payload.userId);
  if (!user || user.status !== "active") {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "User account is inactive." },
      headers: baseHeaders,
    };
  }

  const groups = await getUserGroups(env.DB, user.id);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const isOtc = payload.amr.includes("otc");
  const effectiveTtl = payload.sessionExpiresAt
    ? Math.max(60, Math.min(ID_TOKEN_TTL_SECONDS, payload.sessionExpiresAt - nowSeconds))
    : ID_TOKEN_TTL_SECONDS;
  const issuer = env.ISSUER_URL.replace(/\/+$/g, "");
  const privateJwk = parseJwk(env.OIDC_SIGNING_PRIVATE_JWK);
  const idTokenClaims: Record<string, unknown> = {
    iss: issuer,
    sub: user.id,
    aud: client.client_id,
    iat: nowSeconds,
    exp: nowSeconds + effectiveTtl,
    auth_time: payload.authTime,
    email: user.email,
    email_verified: true,
    name: user.display_name,
    preferred_username: user.username,
    groups,
    amr: payload.amr,
    otc: isOtc ? "true" : "false",
  };
  if (payload.nonce) {
    idTokenClaims.nonce = payload.nonce;
  }

  const idToken = await signJwtEs256(idTokenClaims, privateJwk);
  const accessToken = randomToken(32);
  const accessTokenHash = await sha256Hex(accessToken);
  await storeAccessToken(env.DB, {
    tokenHash: accessTokenHash,
    userId: user.id,
    clientId: client.client_id,
    scope: payload.scope,
    amr: payload.amr,
    authTime: payload.authTime,
    expiresAt: nowSeconds + effectiveTtl,
  });

  await writeAuditLog(env.DB, {
    eventType: "oidc.token_issued",
    userId: user.id,
    actor: client.client_id,
    ipAddress,
    metadata: { scope: payload.scope, amr: payload.amr, otc: isOtc, expiresIn: effectiveTtl },
  });

  return {
    status: 200,
    body: {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: effectiveTtl,
      id_token: idToken,
      scope: payload.scope,
    },
    headers: baseHeaders,
  };
}

export async function handleDeviceAuthorization(
  env: Env,
  form: URLSearchParams,
  ipAddress: string | null,
): Promise<TokenEndpointResult> {
  const baseHeaders = { "Cache-Control": "no-store", Pragma: "no-cache" };
  const clientId = form.get("client_id")?.trim() ?? "";
  if (!clientId) {
    return {
      status: 400,
      body: { error: "invalid_request", error_description: "Missing client_id." },
      headers: baseHeaders,
    };
  }
  const client = await findOidcClient(env.DB, clientId);
  if (!client || client.token_endpoint_auth_method !== "none") {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Unknown or non-public OIDC client." },
      headers: baseHeaders,
    };
  }

  const clientAllowed = resolveClientAllowedScopes(client);
  const defaultScope = SUPPORTED_OIDC_SCOPES.filter((s) => clientAllowed.has(s)).join(" ");
  const rawScope = form.get("scope")?.trim() || defaultScope;
  const scopes = Array.from(new Set(rawScope.split(/\s+/).filter(Boolean)));
  if (
    !scopes.includes("openid") ||
    scopes.some((s) => !SUPPORTED_SCOPE_SET.has(s) || !clientAllowed.has(s))
  ) {
    return {
      status: 400,
      body: { error: "invalid_scope", error_description: "Invalid requested scope." },
      headers: baseHeaders,
    };
  }

  const deviceCode = encodeDeviceCode();
  const userCode = generateDeviceUserCode();
  const normalizedUserCode = normalizeUserCode(userCode);
  const expiresAt = Math.floor(Date.now() / 1000) + DEVICE_CODE_TTL_SECONDS;
  await createDeviceCode(env.DB, {
    deviceCodeHash: await sha256Hex(deviceCode),
    userCodeHash: await sha256Hex(normalizedUserCode),
    clientId: client.client_id,
    scope: scopes.join(" "),
    ipAddress,
    expiresAt,
  });

  const issuer = env.ISSUER_URL.replace(/\/+$/g, "");
  const verificationUri = `${issuer}/device`;
  return {
    status: 200,
    body: {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      verification_uri_complete: `${verificationUri}?code=${encodeURIComponent(userCode)}`,
      expires_in: DEVICE_CODE_TTL_SECONDS,
      interval: DEVICE_CODE_INTERVAL_SECONDS,
    },
    headers: baseHeaders,
  };
}

export async function handleDeviceTokenExchange(
  env: Env,
  authorizationHeader: string | null,
  form: URLSearchParams,
  ipAddress: string | null,
): Promise<TokenEndpointResult> {
  const baseHeaders = { "Cache-Control": "no-store", Pragma: "no-cache" };
  const basic = parseBasicAuth(authorizationHeader);
  const clientId = (basic?.clientId ?? form.get("client_id") ?? "").trim();
  if (!clientId) {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Missing client_id." },
      headers: baseHeaders,
    };
  }
  const client = await findOidcClient(env.DB, clientId);
  if (!client) {
    return {
      status: 401,
      body: { error: "invalid_client", error_description: "Unknown OIDC client." },
      headers: baseHeaders,
    };
  }
  if (client.token_endpoint_auth_method !== "none") {
    const clientSecret = basic?.clientSecret ?? form.get("client_secret") ?? "";
    const candidateHash = await sha256Hex(clientSecret);
    if (!clientSecret || !(await constantTimeEqual(candidateHash, client.client_secret_hash))) {
      return {
        status: 401,
        body: { error: "invalid_client", error_description: "Invalid client credentials." },
        headers: baseHeaders,
      };
    }
  }

  const deviceCode = form.get("device_code")?.trim() ?? "";
  if (!deviceCode) {
    return {
      status: 400,
      body: { error: "invalid_request", error_description: "Missing device_code." },
      headers: baseHeaders,
    };
  }

  const deviceCodeHash = await sha256Hex(deviceCode);
  const row = await findDeviceCodeByDeviceHash(env.DB, deviceCodeHash);
  if (!row || row.client_id !== client.client_id) {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "Unknown device_code." },
      headers: baseHeaders,
    };
  }

  const nowMs = Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  if (row.expires_at <= nowSeconds) {
    return {
      status: 400,
      body: { error: "expired_token", error_description: "The device code has expired." },
      headers: baseHeaders,
    };
  }
  if (row.status === "consumed") {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "Device code already consumed." },
      headers: baseHeaders,
    };
  }
  if (row.status === "denied") {
    return {
      status: 400,
      body: { error: "access_denied", error_description: "User denied the device authorization." },
      headers: baseHeaders,
    };
  }
  if (
    row.last_polled_at !== null &&
    nowMs - row.last_polled_at < DEVICE_CODE_INTERVAL_SECONDS * 1000
  ) {
    await updateDeviceCodePollTime(env.DB, row.id, nowMs);
    return {
      status: 400,
      body: { error: "slow_down", error_description: "Polling too frequently; slow down." },
      headers: baseHeaders,
    };
  }
  if (row.status === "pending") {
    await updateDeviceCodePollTime(env.DB, row.id, nowMs);
    return {
      status: 400,
      body: {
        error: "authorization_pending",
        error_description: "User has not yet approved this device.",
      },
      headers: baseHeaders,
    };
  }

  // row.status === "approved" -> atomic consume
  const consumed = await consumeApprovedDeviceCode(env.DB, row.id, nowSeconds, nowMs);
  if (!consumed || !row.user_id) {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "Device code already consumed or expired." },
      headers: baseHeaders,
    };
  }
  const user = await findUserById(env.DB, row.user_id);
  if (!user || user.status !== "active") {
    return {
      status: 400,
      body: { error: "invalid_grant", error_description: "User account is inactive." },
      headers: baseHeaders,
    };
  }

  const groups = await getUserGroups(env.DB, user.id);
  const amr = parseJsonStringArray(row.amr_json);
  const authTime = row.auth_time ?? nowSeconds;
  const issuer = env.ISSUER_URL.replace(/\/+$/g, "");
  const privateJwk = parseJwk(env.OIDC_SIGNING_PRIVATE_JWK);
  const idToken = await signJwtEs256(
    {
      iss: issuer,
      sub: user.id,
      aud: client.client_id,
      iat: nowSeconds,
      exp: nowSeconds + DEVICE_ACCESS_TOKEN_TTL_SECONDS,
      auth_time: authTime,
      email: user.email,
      email_verified: true,
      name: user.display_name,
      preferred_username: user.username,
      groups,
      amr,
      otc: "false",
    },
    privateJwk,
  );
  const accessToken = randomToken(32);
  await storeAccessToken(env.DB, {
    tokenHash: await sha256Hex(accessToken),
    userId: user.id,
    clientId: client.client_id,
    scope: row.scope,
    amr,
    authTime,
    expiresAt: nowSeconds + DEVICE_ACCESS_TOKEN_TTL_SECONDS,
  });

  await writeAuditLog(env.DB, {
    eventType: "oidc.device_token_issued",
    userId: user.id,
    actor: client.client_id,
    ipAddress,
    metadata: { scope: row.scope, amr },
  });

  return {
    status: 200,
    body: {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: DEVICE_ACCESS_TOKEN_TTL_SECONDS,
      id_token: idToken,
      scope: row.scope,
    },
    headers: baseHeaders,
  };
}

export async function resolveBearerAccessToken(
  env: Env,
  authorizationHeader: string | null,
): Promise<{ token: AccessTokenRow; user: UserRow; groups: string[]; amr: string[] } | null> {
  const match = authorizationHeader ? /^Bearer\s+(\S+)\s*$/i.exec(authorizationHeader) : null;
  if (!match || !match[1]) return null;
  const tokenRow = await findActiveAccessToken(env.DB, await sha256Hex(match[1]));
  if (!tokenRow) return null;
  const user = await findUserById(env.DB, tokenRow.user_id);
  if (!user || user.status !== "active") return null;
  const groups = await getUserGroups(env.DB, user.id);
  return {
    token: tokenRow,
    user,
    groups,
    amr: parseJsonStringArray(tokenRow.amr_json),
  };
}

export async function handleUserInfo(
  env: Env,
  authorizationHeader: string | null,
): Promise<TokenEndpointResult> {
  const baseHeaders = { "Cache-Control": "no-store", Pragma: "no-cache" };
  const match = authorizationHeader ? /^Bearer\s+(\S+)\s*$/i.exec(authorizationHeader) : null;
  if (!match || !match[1]) {
    return {
      status: 401,
      body: { error: "invalid_token", error_description: "Missing Bearer access token." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Bearer realm="oauth2"' },
    };
  }
  const tokenHash = await sha256Hex(match[1]);
  const tokenRow = await findActiveAccessToken(env.DB, tokenHash);
  if (!tokenRow) {
    return {
      status: 401,
      body: { error: "invalid_token", error_description: "Access token invalid or expired." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Bearer realm="oauth2", error="invalid_token"' },
    };
  }
  const user = await findUserById(env.DB, tokenRow.user_id);
  if (!user || user.status !== "active") {
    return {
      status: 401,
      body: { error: "invalid_token", error_description: "User account is inactive." },
      headers: { ...baseHeaders, "WWW-Authenticate": 'Bearer realm="oauth2", error="invalid_token"' },
    };
  }
  const groups = await getUserGroups(env.DB, user.id);
  return {
    status: 200,
    body: {
      sub: user.id,
      email: user.email,
      email_verified: true,
      name: user.display_name,
      preferred_username: user.username,
      groups,
      otc: parseJsonStringArray(tokenRow.amr_json).includes("otc") ? "true" : "false",
    },
    headers: baseHeaders,
  };
}
