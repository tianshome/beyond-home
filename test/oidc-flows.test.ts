import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  encryptSecret,
  hashPassword,
  randomToken,
  sha256Base64Url,
  sha256Hex,
  verifyJwtEs256,
  type EcJwk,
} from "../src/crypto.ts";
import { base32Decode, base32Encode, computeTotp } from "../src/totp.ts";
import type {
  AuthCoordinatorNamespace,
  AuthCoordinatorStub,
  D1DatabaseLike,
  D1PreparedStatementLike,
  Env,
} from "../src/types.ts";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "cloudflare:workers") {
      return { url: "data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }", shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
});

const { default: worker } = await import("../src/index.ts");

class SqliteD1Mock implements D1DatabaseLike {
  readonly db: DatabaseSync;

  constructor(schemaSql: string) {
    this.db = new DatabaseSync(":memory:");
    this.db.exec(schemaSql);
  }

  prepare(query: string): D1PreparedStatementLike {
    const db = this.db;
    const makeStmt = (bound: unknown[]): D1PreparedStatementLike => ({
      bind(...values: unknown[]) {
        return makeStmt(values);
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        const row = db.prepare(query).get(...(bound as never[])) as Record<string, unknown> | undefined;
        if (!row) return null;
        if (colName) return (row[colName] as T) ?? null;
        return row as T;
      },
      async all<T = Record<string, unknown>>() {
        const results = db.prepare(query).all(...(bound as never[])) as T[];
        return { results, success: true };
      },
      async run() {
        const res = db.prepare(query).run(...(bound as never[]));
        return { success: true, meta: { changes: Number(res.changes) } };
      },
    });
    return makeStmt([]);
  }

  async batch<T = unknown>(statements: D1PreparedStatementLike[]) {
    const out: Array<{ results: T[]; success: boolean }> = [];
    for (const stmt of statements) {
      await stmt.run();
      out.push({ results: [], success: true });
    }
    return out;
  }
}

class MemoryCoordinatorNamespace implements AuthCoordinatorNamespace {
  readonly shards = new Map<string, AuthCoordinatorStub>();
  readonly shardNames: string[] = [];

  getByName(name: string): AuthCoordinatorStub {
    let stub = this.shards.get(name);
    if (!stub) {
      this.shardNames.push(name);
      const rates = new Map<string, { count: number; resetAt: number }>();
      const challenges = new Map<string, { payload: string; expiresAt: number }>();
      const codes = new Map<string, { payload: string; expiresAt: number }>();
      const totpSteps = new Map<string, number>();

      stub = {
        async checkRateLimit(bucketKey, maxAttempts, windowMs) {
          const now = Date.now();
          const cur = rates.get(bucketKey);
          if (!cur || cur.resetAt <= now) {
            const resetAt = now + windowMs;
            rates.set(bucketKey, { count: 1, resetAt });
            return { allowed: true, remaining: maxAttempts - 1, resetAt, retryAfterSeconds: 0 };
          }
          cur.count += 1;
          const allowed = cur.count <= maxAttempts;
          return {
            allowed,
            remaining: Math.max(0, maxAttempts - cur.count),
            resetAt: cur.resetAt,
            retryAfterSeconds: allowed ? 0 : Math.ceil((cur.resetAt - now) / 1000),
          };
        },
        async storeChallenge(id, payloadJson, ttlMs) {
          challenges.set(id, { payload: payloadJson, expiresAt: Date.now() + ttlMs });
        },
        async consumeChallenge(id) {
          const item = challenges.get(id);
          challenges.delete(id);
          if (!item || item.expiresAt <= Date.now()) return null;
          return item.payload;
        },
        async storeAuthCode(codeHash, payloadJson, ttlMs) {
          codes.set(codeHash, { payload: payloadJson, expiresAt: Date.now() + ttlMs });
        },
        async consumeAuthCode(codeHash) {
          const item = codes.get(codeHash);
          codes.delete(codeHash);
          if (!item || item.expiresAt <= Date.now()) return null;
          return item.payload;
        },
        async recordUniqueNonce(kind, key, ttlMs) {
          const fullKey = `${kind}:${key}`;
          const existing = challenges.get(fullKey);
          if (existing && existing.expiresAt > Date.now()) return false;
          challenges.set(fullKey, { payload: "1", expiresAt: Date.now() + ttlMs });
          return true;
        },
        async checkAndRecordTotpStep(userId, step) {
          const prev = totpSteps.get(userId);
          if (prev !== undefined && step <= prev) return false;
          totpSteps.set(userId, step);
          return true;
        },
        async createSshSession() {
          return true;
        },
        async getSshSession() {
          return null;
        },
        async resolveSshSession() {
          return false;
        },
        async waitSshSession() {
          return { status: "not_found" };
        },
        async createSshLinkSession() {
          return true;
        },
        async getSshLinkSession() {
          return null;
        },
        async resolveSshLinkSession() {
          return false;
        },
        async waitSshLinkSession() {
          return { status: "not_found" };
        },
      };
      this.shards.set(name, stub);
    }
    return stub;
  }
}

async function createTestHarness() {
  const schema1 = readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8");
  const schema2 = readFileSync(new URL("../migrations/0002_ssh_ca.sql", import.meta.url), "utf8");
  const schema3 = readFileSync(new URL("../migrations/0003_one_time_codes.sql", import.meta.url), "utf8");
  const schema4 = readFileSync(new URL("../migrations/0004_ssh_agents.sql", import.meta.url), "utf8");
  const schema5 = readFileSync(new URL("../migrations/0005_security_hardening.sql", import.meta.url), "utf8");
  const schema6 = readFileSync(new URL("../migrations/0006_password_reset.sql", import.meta.url), "utf8");
  const schema7 = readFileSync(new URL("../migrations/0007_ssh_service_principals.sql", import.meta.url), "utf8");
  const db = new SqliteD1Mock(`${schema1}\n${schema2}\n${schema3}\n${schema4}\n${schema5}\n${schema6}\n${schema7}`);
  const coord = new MemoryCoordinatorNamespace();
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const privJwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as EcJwk;
  const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as EcJwk;
  privJwk.kid = "j7n-test-kid";
  pubJwk.kid = "j7n-test-kid";

  const sshKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const sshPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", sshKp.privateKey));
  const sshPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", sshKp.publicKey));

  const adminToken = randomToken(32);
  const encryptionKey = randomToken(32);
  const clientSecret = "client+secret/with=chars:123456";
  const env: Env = {
    DB: db,
    AUTH_COORDINATOR: coord,
    ISSUER_URL: "https://auth.example.org",
    RP_ID: "auth.example.org",
    RP_NAME: "j7n Zero-Trust SSO",
    OIDC_SIGNING_PRIVATE_JWK: JSON.stringify(privJwk),
    OIDC_SIGNING_PUBLIC_JWK: JSON.stringify(pubJwk),
    SSO_ENCRYPTION_KEY: encryptionKey,
    ADMIN_API_TOKEN_HASH: await sha256Hex(adminToken),
    SSH_CA_ED25519_PKCS8_B64: Buffer.from(sshPkcs8).toString("base64"),
    SSH_CA_ED25519_PUB_RAW_B64: Buffer.from(sshPubRaw).toString("base64"),
  };

  return { db, coord, env, adminToken, encryptionKey, clientSecret, pubJwk };
}

function mergeCookies(existing: Record<string, string>, res: Response): Record<string, string> {
  const next = { ...existing };
  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [];
  for (const sc of setCookies) {
    const pair = sc.split(";")[0] ?? "";
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const k = pair.slice(0, eq).trim();
    const v = pair.slice(eq + 1).trim();
    if (v === "" || sc.includes("Max-Age=0")) {
      delete next[k];
    } else {
      next[k] = decodeURIComponent(v);
    }
  }
  return next;
}

function cookieHeader(jar: Record<string, string>): string {
  return Object.entries(jar)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join("; ");
}

describe("OIDC 1.0 + Auth + Admin E2E", () => {
  it("serves discovery, JWKS, static assets, and security headers", async () => {
    const { env } = await createTestHarness();
    const discRes = await worker.fetch(
      new Request("https://auth.example.org/.well-known/openid-configuration"),
      env,
    );
    assert.equal(discRes.status, 200);
    assert.equal(discRes.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains");
    assert.equal(discRes.headers.get("X-Content-Type-Options"), "nosniff");
    const disc = (await discRes.json()) as Record<string, unknown>;
    assert.equal(disc.issuer, "https://auth.example.org");
    assert.deepEqual(disc.id_token_signing_alg_values_supported, ["ES256"]);
    assert.deepEqual(disc.code_challenge_methods_supported, ["S256"]);
    assert.deepEqual(disc.token_endpoint_auth_methods_supported, [
      "client_secret_basic",
      "client_secret_post",
      "none",
    ]);
    assert.equal(disc.device_authorization_endpoint, "https://auth.example.org/oauth2/device_authorization");
    assert.ok((disc.grant_types_supported as string[]).includes("urn:ietf:params:oauth:grant-type:device_code"));
    assert.ok((disc.scopes_supported as string[]).includes("ssh:sign"));
    assert.ok((disc.claims_supported as string[]).includes("groups"));
    assert.ok((disc.claims_supported as string[]).includes("amr"));

    const jwksRes = await worker.fetch(new Request("https://auth.example.org/.well-known/jwks.json"), env);
    assert.equal(jwksRes.status, 200);
    assert.equal(jwksRes.headers.get("Cache-Control"), "public, max-age=300");
    const jwks = (await jwksRes.json()) as { keys: EcJwk[] };
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0]?.alg, "ES256");
    assert.equal(jwks.keys[0]?.use, "sig");
    assert.equal(jwks.keys[0]?.d, undefined);

    const jsRes = await worker.fetch(new Request("https://auth.example.org/static/auth.js"), env);
    assert.equal(jsRes.status, 200);
    assert.ok(jsRes.headers.get("Content-Type")?.includes("javascript"));

    const cssRes = await worker.fetch(new Request("https://auth.example.org/static/auth.css"), env);
    assert.equal(cssRes.status, 200);
    assert.ok(cssRes.headers.get("Content-Type")?.includes("text/css"));

    const homeRes = await worker.fetch(new Request("https://auth.example.org/"), env);
    assert.equal(homeRes.status, 200);
    const csp = homeRes.headers.get("Content-Security-Policy") ?? "";
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(!csp.includes("'unsafe-inline'"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
  });

  it("enforces admin bearer auth and runs full OIDC PKCE + TOTP replay + invite isolation flow", async () => {
    const { db, coord, env, adminToken, encryptionKey, clientSecret, pubJwk } =
      await createTestHarness();

    // Admin auth rejected without valid token
    const unauthAdmin = await worker.fetch(
      new Request("https://auth.example.org/api/admin/users"),
      env,
    );
    assert.equal(unauthAdmin.status, 401);

    // Create OIDC client via admin API
    const redirectUri = "https://tianshome.cloudflareaccess.com/cdn-cgi/access/callback";
    const createClientRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/clients", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${adminToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          clientId: "cloudflare-access-tianshome",
          name: "Cloudflare Access",
          redirectUris: [redirectUri],
          clientSecret,
          requirePkce: true,
        }),
      }),
      env,
    );
    assert.equal(createClientRes.status, 201);

    // Create user with groups
    const createUserRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/users", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${adminToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          email: "admin@j7n.moe",
          username: "jacob",
          displayName: "Jacob",
          groups: ["admins", "j7n-access"],
        }),
      }),
      env,
    );
    assert.equal(createUserRes.status, 201);
    const createdUser = (await createUserRes.json()) as { id: string };

    // Set password & TOTP directly in mock DB for login testing
    const password = "SuperStrongPassword!2026";
    const totpSecretBytes = new TextEncoder().encode("12345678901234567890");
    const totpEnc = await encryptSecret(base32Encode(totpSecretBytes), encryptionKey);
    await db
      .prepare(
        "UPDATE users SET password_hash = ?, totp_secret_enc = ?, totp_enabled = 1 WHERE id = ?",
      )
      .bind(await hashPassword(password), totpEnc, createdUser.id)
      .run();

    // Test invalid invite token -> 403
    const badInvite = await worker.fetch(
      new Request("https://auth.example.org/enroll?token=invalid"),
      env,
    );
    assert.equal(badInvite.status, 403);

    // Create valid single-use invite token
    const inviteRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/invites", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${adminToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: "admin@j7n.moe", ttlHours: 24 }),
      }),
      env,
    );
    assert.equal(inviteRes.status, 201);
    const { enrollUrl } = (await inviteRes.json()) as { enrollUrl: string };

    // Open invite URL -> 302 to /enroll + __Host-enroll_sess cookie
    let enrollJar: Record<string, string> = {};
    const enrollHit = await worker.fetch(new Request(enrollUrl), env);
    assert.equal(enrollHit.status, 302);
    assert.equal(enrollHit.headers.get("Location"), "/enroll");
    enrollJar = mergeCookies(enrollJar, enrollHit);
    assert.ok(enrollJar["__Host-enroll_sess"]);

    // Replay same invite URL -> 403
    const replayInvite = await worker.fetch(new Request(enrollUrl), env);
    assert.equal(replayInvite.status, 403);

    // Enrollment session MUST NOT mint an OIDC authorization code
    const verifier = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const challenge = await sha256Base64Url(verifier);
    const authParams = new URLSearchParams({
      client_id: "cloudflare-access-tianshome",
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid email profile groups",
      state: "xyz-state",
      nonce: "abc-nonce",
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const enrollAuthz = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(enrollJar) },
      }),
      env,
    );
    assert.equal(enrollAuthz.status, 200, "enroll cookie must render login, not issue code");

    // Reject unregistered redirect_uri and invalid client_id
    const badRedir = await worker.fetch(
      new Request(
        `https://auth.example.org/oauth2/authorize?client_id=cloudflare-access-tianshome&redirect_uri=https://evil.example/cb&response_type=code&scope=openid`,
      ),
      env,
    );
    assert.equal(badRedir.status, 400);

    // Get login page + CSRF cookie
    let jar: Record<string, string> = {};
    const loginPage = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`),
      env,
    );
    assert.equal(loginPage.status, 200);
    jar = mergeCookies(jar, loginPage);
    const csrf = jar["__Host-csrf"];
    assert.ok(csrf);

    // Missing CSRF token -> 403
    const noCsrf = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader(jar) },
        body: JSON.stringify({ identifier: "admin@j7n.moe", password, code: "123456" }),
      }),
      env,
    );
    assert.equal(noCsrf.status, 403);

    // Login with password + TOTP
    const code = await computeTotp(totpSecretBytes, Date.now(), 30, 6, "SHA-1");
    const loginRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({
          identifier: "admin@j7n.moe",
          password,
          code,
          authorizeQuery: authParams.toString(),
        }),
      }),
      env,
    );
    assert.equal(loginRes.status, 200);
    jar = mergeCookies(jar, loginRes);
    assert.ok(jar["__Host-sso_sess"]);

    // Replay same TOTP code -> 401 rejected!
    const replayTotp = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ identifier: "admin@j7n.moe", password, code }),
      }),
      env,
    );
    assert.equal(replayTotp.status, 401);

    // Authorize with active SSO session -> 302 with code
    const authzRes = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(jar) },
      }),
      env,
    );
    assert.equal(authzRes.status, 302);
    const loc = new URL(authzRes.headers.get("Location") ?? "");
    assert.equal(loc.origin + loc.pathname, redirectUri);
    assert.equal(loc.searchParams.get("state"), "xyz-state");
    const authCode = loc.searchParams.get("code") ?? "";
    assert.ok(authCode.length >= 32);

    // Token exchange via client_secret_basic with RFC 6749 §2.3.1 percent-encoding
    const basicHeader =
      "Basic " + btoa(`cloudflare-access-tianshome:${encodeURIComponent(clientSecret)}`);
    const tokenRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: {
          Authorization: basicHeader,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    assert.equal(tokenRes.status, 200);
    assert.equal(tokenRes.headers.get("Cache-Control"), "no-store");
    const tokenBody = (await tokenRes.json()) as {
      access_token: string;
      id_token: string;
      token_type: string;
    };
    assert.equal(tokenBody.token_type, "Bearer");

    const verifiedId = await verifyJwtEs256(tokenBody.id_token, pubJwk, {
      issuer: "https://auth.example.org",
      audience: "cloudflare-access-tianshome",
    });
    assert.equal(verifiedId.valid, true);
    assert.equal(verifiedId.payload?.email, "admin@j7n.moe");
    assert.equal(verifiedId.payload?.email_verified, true);
    assert.equal(verifiedId.payload?.nonce, "abc-nonce");
    assert.deepEqual(verifiedId.payload?.groups, ["admins", "j7n-access"]);
    assert.deepEqual(verifiedId.payload?.amr, ["pwd", "otp"]);

    // Replay same authorization code -> 400 invalid_grant
    const replayCodeRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: {
          Authorization: basicHeader,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    assert.equal(replayCodeRes.status, 400);

    // UserInfo endpoint
    const uiRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/userinfo", {
        headers: { Authorization: `Bearer ${tokenBody.access_token}` },
      }),
      env,
    );
    assert.equal(uiRes.status, 200);
    const uiBody = (await uiRes.json()) as Record<string, unknown>;
    assert.equal(uiBody.sub, createdUser.id);
    assert.equal(uiBody.email, "admin@j7n.moe");
    assert.deepEqual(uiBody.groups, ["admins", "j7n-access"]);

    // Also verify client_secret_post works & wrong PKCE verifier fails
    const authzRes2 = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(jar) },
      }),
      env,
    );
    const authCode2 = new URL(authzRes2.headers.get("Location") ?? "").searchParams.get("code") ?? "";
    const badPkceRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: authCode2,
          redirect_uri: redirectUri,
          client_id: "cloudflare-access-tianshome",
          client_secret: clientSecret,
          code_verifier: "wrong-verifier-value-that-is-at-least-43-characters-long",
        }).toString(),
      }),
      env,
    );
    assert.equal(badPkceRes.status, 400);

    // Valid client_secret_post succeeds
    const authzRes3 = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(jar) },
      }),
      env,
    );
    const authCode3 = new URL(authzRes3.headers.get("Location") ?? "").searchParams.get("code") ?? "";
    const postRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: authCode3,
          redirect_uri: redirectUri,
          client_id: "cloudflare-access-tianshome",
          client_secret: clientSecret,
          code_verifier: verifier,
        }).toString(),
      }),
      env,
    );
    assert.equal(postRes.status, 200);

    // Account TOTP begin + confirm issues 8 recovery codes and works for login once
    const beginRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/totp/begin", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: "{}",
      }),
      env,
    );
    assert.equal(beginRes.status, 200);
    const beginData = (await beginRes.json()) as {
      secretBase32: string;
      otpauthUri: string;
      qrSvg: string;
    };
    assert.ok(beginData.qrSvg.includes("<svg"));
    assert.ok(beginData.otpauthUri.startsWith("otpauth://totp/"));

    const confirmCode = await computeTotp(base32Decode(beginData.secretBase32), Date.now(), 30, 6);
    const confirmRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/totp/confirm", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ code: confirmCode }),
      }),
      env,
    );
    assert.equal(confirmRes.status, 200);
    const confirmData = (await confirmRes.json()) as { ok: boolean; recoveryCodes: string[] };
    assert.equal(confirmData.recoveryCodes.length, 8);

    // Login with single-use recovery code succeeds once, replay fails
    const rc = confirmData.recoveryCodes[0] ?? "";
    const rcLogin = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ identifier: "admin@j7n.moe", password, code: rc }),
      }),
      env,
    );
    assert.equal(rcLogin.status, 200);
    const rcReplay = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ identifier: "admin@j7n.moe", password, code: rc }),
      }),
      env,
    );
    assert.equal(rcReplay.status, 401);

    // Verify DO sharding uses prefixes ip:, user:, code: (never a single global shard)
    assert.ok(coord.shardNames.some((n) => n.startsWith("ip:")));
    assert.ok(coord.shardNames.some((n) => n.startsWith("user:")));
    assert.ok(coord.shardNames.some((n) => n.startsWith("code:")));
    assert.ok(!coord.shardNames.includes("global"));
  });

  it("rate-limits canonical user.id across email vs username on TOTP login", async () => {
    const { db, env } = await createTestHarness();
    const userId = "user-rl-1";
    const now = new Date().toISOString();
    await db
      .prepare(
        "INSERT INTO users (id, email, username, display_name, password_hash, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)",
      )
      .bind(userId, "admin@j7n.moe", "jacob", "Jacob", await hashPassword("ValidPassphrase!2026"), now, now)
      .run();

    const page = await worker.fetch(new Request("https://auth.example.org/login"), env);
    const jar = mergeCookies({}, page);
    const csrf = jar["__Host-csrf"] ?? "";

    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const identifier = i % 2 === 0 ? "admin@j7n.moe" : "jacob";
      const res = await worker.fetch(
        new Request("https://auth.example.org/api/auth/totp/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            Cookie: cookieHeader(jar),
          },
          body: JSON.stringify({
            identifier,
            password: "WrongPassword!2026",
            code: "000000",
          }),
        }),
        env,
      );
      statuses.push(res.status);
    }
    assert.deepEqual(statuses, [401, 401, 401, 401, 401, 429]);
  });

  it("blocks ssh:sign on /oauth2/authorize, groups IPv6 /64, avoids remote TOTP lockout, and protects u2f/options", async () => {
    const { db, env, adminToken } = await createTestHarness();
    const redirectUri = "https://access.example.test/cdn-cgi/access/callback";
    await worker.fetch(
      new Request("https://auth.example.org/api/admin/clients", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          clientId: "web-client",
          name: "Web App",
          redirectUris: [redirectUri],
          clientSecret: "super-secret-client-value-1234",
        }),
      }),
      env,
    );

    // 1. ssh:sign must be rejected on /oauth2/authorize even for valid client
    const sshScopeRes = await worker.fetch(
      new Request(
        `https://auth.example.org/oauth2/authorize?client_id=web-client&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=${encodeURIComponent("openid ssh:sign")}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256`,
      ),
      env,
    );
    assert.equal(sshScopeRes.status, 302);
    assert.ok((sshScopeRes.headers.get("Location") ?? "").includes("error=invalid_scope"));

    // 2. Seed user with password + TOTP
    const password = "CorrectHorseBattery!2026";
    const totpSecretBytes = new TextEncoder().encode("12345678901234567890");
    const totpEnc = await encryptSecret(base32Encode(totpSecretBytes), env.SSO_ENCRYPTION_KEY);
    const nowIso = new Date().toISOString();
    await db
      .prepare(
        "INSERT INTO users (id, email, username, display_name, password_hash, totp_secret_enc, totp_enabled, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)",
      )
      .bind("u-sec-1", "alice@j7n.moe", "alice", "Alice", await hashPassword(password), totpEnc, nowIso, nowIso)
      .run();

    const page = await worker.fetch(new Request("https://auth.example.org/login"), env);
    const jar = mergeCookies({}, page);
    const csrf = jar["__Host-csrf"] ?? "";

    // 3. Attacker on IPv6 2001:db8:1:2::1..6 shares /64 bucket and gets 429 on 6th attempt
    for (let i = 0; i < 6; i++) {
      const res = await worker.fetch(
        new Request("https://auth.example.org/api/auth/totp/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            "cf-connecting-ip": `2001:db8:1:2::${i + 1}`,
            Cookie: cookieHeader(jar),
          },
          body: JSON.stringify({ identifier: "alice@j7n.moe", password: "WrongPassword!999", code: "000000" }),
        }),
        env,
      );
      assert.equal(res.status, i < 5 ? 401 : 429);
    }

    // 4. Legitimate user from another IP can still log in (no remote lockout DoS)
    const validTotp = await computeTotp(totpSecretBytes, Date.now(), 30, 6, "SHA-1");
    const victimLogin = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          "cf-connecting-ip": "198.51.100.77",
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ identifier: "alice@j7n.moe", password, code: validTotp }),
      }),
      env,
    );
    assert.equal(victimLogin.status, 200);

    // 5. /api/auth/u2f/options requires password and returns uniform 401 for unknown user vs wrong password
    const missingPw = await worker.fetch(
      new Request("https://auth.example.org/api/auth/u2f/options", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ identifier: "alice@j7n.moe" }),
      }),
      env,
    );
    assert.equal(missingPw.status, 400);

    const unknownU2f = await worker.fetch(
      new Request("https://auth.example.org/api/auth/u2f/options", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ identifier: "nobody@j7n.moe", password: "wrong" }),
      }),
      env,
    );
    const wrongPwU2f = await worker.fetch(
      new Request("https://auth.example.org/api/auth/u2f/options", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieHeader(jar) },
        body: JSON.stringify({ identifier: "alice@j7n.moe", password: "wrong" }),
      }),
      env,
    );
    assert.equal(unknownU2f.status, 401);
    assert.equal(wrongPwU2f.status, 401);
    assert.deepEqual(await unknownU2f.json(), await wrongPwU2f.json());

    // 6. Stale MFA session cannot call /api/account/totp/begin, /webauthn/register/options, or /otc/create
    const staleToken = randomToken(32);
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind("sess-stale", await sha256Hex(staleToken), "u-sec-1", JSON.stringify(["pwd", "otp"]), nowSec - 7200, nowSec + 3600, nowIso)
      .run();
    const staleJar = { "__Host-sso_sess": staleToken, "__Host-csrf": csrf };
    for (const path of ["/api/account/totp/begin", "/api/account/webauthn/register/options", "/api/account/otc/create"]) {
      const r = await worker.fetch(
        new Request(`https://auth.example.org${path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieHeader(staleJar) },
          body: JSON.stringify(path.includes("webauthn") ? { kind: "passkey", name: "k" } : {}),
        }),
        env,
      );
      assert.equal(r.status, 403, `${path} must reject stale MFA session`);
      const body = (await r.json()) as { reauthUrl?: string };
      assert.equal(body.reauthUrl, "/login?return_to=%2Faccount");
    }

    // 7. Oversized JSON body returns 413
    const bigRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          "cf-connecting-ip": "198.51.100.88",
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ pad: "x".repeat(70_000) }),
      }),
      env,
    );
    assert.equal(bigRes.status, 413);

    // 8. Password change revokes other sessions and access tokens
    const freshJar = mergeCookies(jar, victimLogin);
    await db
      .prepare(
        "INSERT INTO access_tokens (id, token_hash, user_id, client_id, scope, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'web-client', 'openid', ?, ?, ?, ?)",
      )
      .bind("at-1", await sha256Hex("tok-1"), "u-sec-1", JSON.stringify(["pwd", "otp"]), nowSec, nowSec + 3600, nowIso)
      .run();
    const pwRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/password", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieHeader(freshJar) },
        body: JSON.stringify({ currentPassword: password, newPassword: "BrandNewPassword!2026" }),
      }),
      env,
    );
    assert.equal(pwRes.status, 200);
    const staleStill = await db.prepare("SELECT id FROM sessions WHERE id = 'sess-stale'").first();
    const tokenStill = await db.prepare("SELECT id FROM access_tokens WHERE id = 'at-1'").first();
    assert.equal(staleStill, null);
    assert.equal(tokenStill, null);
  });
});
