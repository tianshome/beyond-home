import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  encryptSecret,
  generateOneTimeCode,
  hashPassword,
  normalizeOneTimeCode,
  randomToken,
  sha256Hex,
  type EcJwk,
} from "../src/crypto.ts";
import { base32Encode, computeTotp } from "../src/totp.ts";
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
      return {
        url: "data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        shortCircuit: true,
      };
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
        return {
          success: true,
          meta: { changes: Number(res.changes), last_row_id: Number(res.lastInsertRowid) },
        };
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

  getByName(name: string): AuthCoordinatorStub {
    let stub = this.shards.get(name);
    if (!stub) {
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

function mergeCookies(existing: Record<string, string>, res: Response): Record<string, string> {
  const next = { ...existing };
  for (const sc of res.headers.getSetCookie()) {
    const pair = sc.split(";")[0] ?? "";
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const k = pair.slice(0, eq).trim();
    const v = pair.slice(eq + 1).trim();
    if (!v || sc.includes("Max-Age=0")) delete next[k];
    else next[k] = decodeURIComponent(v);
  }
  return next;
}

function cookieHeader(jar: Record<string, string>): string {
  return Object.entries(jar)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join("; ");
}

async function createResetTestHarness() {
  const s1 = readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8");
  const s2 = readFileSync(new URL("../migrations/0002_ssh_ca.sql", import.meta.url), "utf8");
  const s3 = readFileSync(new URL("../migrations/0003_one_time_codes.sql", import.meta.url), "utf8");
  const s4 = readFileSync(new URL("../migrations/0004_ssh_agents.sql", import.meta.url), "utf8");
  const s5 = readFileSync(new URL("../migrations/0005_security_hardening.sql", import.meta.url), "utf8");
  const s6 = readFileSync(new URL("../migrations/0006_password_reset.sql", import.meta.url), "utf8");
  const s7 = readFileSync(new URL("../migrations/0007_ssh_service_principals.sql", import.meta.url), "utf8");
  const db = new SqliteD1Mock(`${s1}\n${s2}\n${s3}\n${s4}\n${s5}\n${s6}\n${s7}`);
  const coord = new MemoryCoordinatorNamespace();

  const oidcKp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const privJwk = (await crypto.subtle.exportKey("jwk", oidcKp.privateKey)) as EcJwk;
  const pubJwk = (await crypto.subtle.exportKey("jwk", oidcKp.publicKey)) as EcJwk;
  privJwk.kid = "j7n-pw-reset-kid";
  pubJwk.kid = "j7n-pw-reset-kid";

  const sshKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const sshPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", sshKp.privateKey));
  const sshPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", sshKp.publicKey));

  const adminToken = randomToken(32);
  const encryptionKey = randomToken(32);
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

  const oldPassword = "OldStrongPassword!2026";
  const totpSecretBytes = new TextEncoder().encode("12345678901234567890");
  const totpEnc = await encryptSecret(base32Encode(totpSecretBytes), encryptionKey);

  const createUserRes = await worker.fetch(
    new Request("https://auth.example.org/api/admin/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.org",
        username: "alice",
        displayName: "Alice Example",
        groups: ["users"],
      }),
    }),
    env,
  );
  const { id: userId } = (await createUserRes.json()) as { id: string };
  await db
    .prepare("UPDATE users SET password_hash = ?, totp_secret_enc = ?, totp_enabled = 1 WHERE id = ?")
    .bind(await hashPassword(oldPassword), totpEnc, userId)
    .run();

  const createDisabledRes = await worker.fetch(
    new Request("https://auth.example.org/api/admin/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "disabled@example.org",
        username: "disabled",
        displayName: "Disabled User",
        groups: [],
      }),
    }),
    env,
  );
  const { id: disabledUserId } = (await createDisabledRes.json()) as { id: string };
  await db
    .prepare("UPDATE users SET status = 'disabled' WHERE id = ?")
    .bind(disabledUserId)
    .run();

  await worker.fetch(
    new Request("https://auth.example.org/api/admin/clients", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        clientId: "reset-test-client",
        name: "Reset Test Client",
        redirectUris: ["https://app.example.org/callback"],
        clientSecret: "reset-test-client-secret-2026",
      }),
    }),
    env,
  );

  return { db, env, adminToken, userId, disabledUserId, oldPassword, totpSecretBytes };
}

function runCli(
  args: string[],
  extraEnv: Record<string, string>,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const scriptPath = new URL("../scripts/sso-admin", import.meta.url).pathname;
  return new Promise((resolve) => {
    const child = spawn(scriptPath, args, {
      env: { ...process.env, ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr += String(chunk);
    });
    child.on("close", (code) => {
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

describe("Password reset Worker routes & Admin API", () => {
  it("enforces admin auth, validates targets, clamps TTL, handles PRG link-scanner safety, single-use reset, and session invalidation", async () => {
    const h = await createResetTestHarness();

    // Admin bearer auth enforced
    for (const [method, path] of [
      ["GET", "/api/admin/password-resets"],
      ["POST", "/api/admin/password-resets"],
      ["POST", "/api/admin/password-resets/revoke"],
    ] as const) {
      const r = await worker.fetch(new Request(`https://auth.example.org${path}`, { method }), h.env);
      assert.equal(r.status, 401, `${method} ${path} must require admin bearer token`);
    }

    // Reject unknown and disabled users
    const missingUserRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "nobody@example.org" }),
      }),
      h.env,
    );
    assert.equal(missingUserRes.status, 404);

    const disabledUserRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ userId: h.disabledUserId }),
      }),
      h.env,
    );
    assert.equal(disabledUserRes.status, 404);

    // Clamp TTL low (0 -> 1) and high (9999 -> 1440)
    const lowTtlRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "alice@example.org", ttlMinutes: 0 }),
      }),
      h.env,
    );
    assert.equal(lowTtlRes.status, 201);
    assert.equal(lowTtlRes.headers.get("Cache-Control"), "no-store");
    const lowTtl = (await lowTtlRes.json()) as { resetId: string; ttlMinutes: number; resetUrl: string };
    assert.equal(lowTtl.ttlMinutes, 1);
    assert.ok(lowTtl.resetUrl.startsWith("https://auth.example.org/reset-password?token="));

    const highTtlRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ userId: h.userId, ttlMinutes: 9999 }),
      }),
      h.env,
    );
    assert.equal(highTtlRes.status, 201);
    const highTtl = (await highTtlRes.json()) as { resetId: string; ttlMinutes: number; resetUrl: string };
    assert.equal(highTtl.ttlMinutes, 1440);

    // Seed existing SSO session, enroll session, and OIDC access token
    const now = Math.floor(Date.now() / 1000);
    const existingSsoToken = randomToken(32);
    const existingEnrollToken = randomToken(32);
    const existingAccessToken = randomToken(32);
    await h.db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind("sess-sso-1", await sha256Hex(existingSsoToken), h.userId, '["pwd","otp"]', now, now + 3600, new Date().toISOString())
      .run();
    await h.db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'enroll', ?, ?, ?, ?)",
      )
      .bind("sess-enroll-1", await sha256Hex(existingEnrollToken), h.userId, '["invite"]', now, now + 3600, new Date().toISOString())
      .run();
    await h.db
      .prepare(
        "INSERT INTO access_tokens (id, token_hash, user_id, client_id, scope, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'reset-test-client', 'openid', '[\"pwd\",\"otp\"]', ?, ?, ?)",
      )
      .bind("at-1", await sha256Hex(existingAccessToken), h.userId, now, now + 3600, new Date().toISOString())
      .run();

    // Missing cookie on GET /reset-password -> 403
    const bareGet = await worker.fetch(new Request("https://auth.example.org/reset-password"), h.env);
    assert.equal(bareGet.status, 403);
    assert.equal(bareGet.headers.get("Referrer-Policy"), "no-referrer");

    // Repeated GET /reset-password?token=... sets HttpOnly Secure SameSite=Lax cookie, redirects, and does NOT consume token
    const rawResetToken = new URL(highTtl.resetUrl).searchParams.get("token") ?? "";
    assert.ok(rawResetToken.length >= 20);
    const scanHit = await worker.fetch(
      new Request(highTtl.resetUrl, { headers: { "CF-Connecting-IP": "198.51.100.1" } }),
      h.env,
    );
    assert.equal(scanHit.status, 302);
    assert.equal(scanHit.headers.get("Location"), "/reset-password");
    assert.equal(scanHit.headers.get("Referrer-Policy"), "no-referrer");
    assert.equal(scanHit.headers.get("Cache-Control"), "no-store");

    const userHit = await worker.fetch(
      new Request(highTtl.resetUrl, { headers: { "CF-Connecting-IP": "198.51.100.2" } }),
      h.env,
    );
    assert.equal(userHit.status, 302);
    assert.equal(userHit.headers.get("Location"), "/reset-password");
    const pwResetSetCookie = userHit.headers.getSetCookie().find((c) => c.startsWith("__Host-pw_reset=")) ?? "";
    assert.ok(pwResetSetCookie.includes("HttpOnly"));
    assert.ok(pwResetSetCookie.includes("Secure"));
    assert.ok(pwResetSetCookie.includes("SameSite=Lax"));

    let jar = mergeCookies(
      { "__Host-sso_sess": existingSsoToken, "__Host-enroll_sess": existingEnrollToken },
      userHit,
    );
    const csrf = jar["__Host-csrf"] ?? "";
    assert.ok(jar["__Host-pw_reset"]);
    assert.ok(csrf);

    // GET /reset-password renders form with strict CSP, no-referrer, and no raw token in HTML
    const formPage = await worker.fetch(
      new Request("https://auth.example.org/reset-password", {
        headers: { Cookie: cookieHeader(jar) },
      }),
      h.env,
    );
    assert.equal(formPage.status, 200);
    assert.equal(formPage.headers.get("Referrer-Policy"), "no-referrer");
    assert.equal(formPage.headers.get("Cache-Control"), "no-store");
    const csp = formPage.headers.get("Content-Security-Policy") ?? "";
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(!csp.includes("'unsafe-inline'"));
    const formHtml = await formPage.text();
    assert.ok(formHtml.includes('id="form-reset-password"'));
    assert.ok(!formHtml.includes(rawResetToken), "raw reset token must not appear in rendered HTML");

    // POST /api/auth/password-reset requires CSRF token
    const noCsrf = await worker.fetch(
      new Request("https://auth.example.org/api/auth/password-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookieHeader(jar),
          "CF-Connecting-IP": "198.51.100.3",
        },
        body: JSON.stringify({ newPassword: "NewStrongPassword!2026" }),
      }),
      h.env,
    );
    assert.equal(noCsrf.status, 403);

    // Short password -> 400 WITHOUT consuming token or clearing cookie
    const shortPw = await worker.fetch(
      new Request("https://auth.example.org/api/auth/password-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
          "CF-Connecting-IP": "198.51.100.3",
        },
        body: JSON.stringify({ newPassword: "too-short" }),
      }),
      h.env,
    );
    assert.equal(shortPw.status, 400);

    // Valid password reset succeeds, clears cookies, does NOT issue SSO session, revokes other sessions/tokens/pending resets
    const newPassword = "BrandNewStrongPassword!2026";
    const resetRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/password-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
          "CF-Connecting-IP": "198.51.100.3",
        },
        body: JSON.stringify({ newPassword }),
      }),
      h.env,
    );
    assert.equal(resetRes.status, 200);
    assert.equal(resetRes.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await resetRes.json(), { ok: true, redirectTo: "/login" });

    const setCookies = resetRes.headers.getSetCookie();
    assert.ok(setCookies.some((c) => c.startsWith("__Host-pw_reset=;") || c.startsWith("__Host-pw_reset=") && c.includes("Max-Age=0")));
    assert.ok(setCookies.some((c) => c.startsWith("__Host-sso_sess=") && c.includes("Max-Age=0")));
    assert.ok(setCookies.some((c) => c.startsWith("__Host-enroll_sess=") && c.includes("Max-Age=0")));
    jar = mergeCookies(jar, resetRes);
    assert.equal(jar["__Host-sso_sess"], undefined);
    assert.equal(jar["__Host-enroll_sess"], undefined);
    assert.equal(jar["__Host-pw_reset"], undefined);

    // All sessions & access tokens deleted from D1
    const sessCount = await h.db.prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ?").bind(h.userId).first<{ cnt: number }>();
    const tokenCount = await h.db.prepare("SELECT COUNT(*) AS cnt FROM access_tokens WHERE user_id = ?").bind(h.userId).first<{ cnt: number }>();
    assert.equal(Number(sessCount?.cnt ?? -1), 0);
    assert.equal(Number(tokenCount?.cnt ?? -1), 0);

    // List verifies statuses and does NOT expose token_hash
    const listRes = await worker.fetch(
      new Request(`https://auth.example.org/api/admin/password-resets?userId=${encodeURIComponent(h.userId)}`, {
        headers: { Authorization: `Bearer ${h.adminToken}` },
      }),
      h.env,
    );
    assert.equal(listRes.status, 200);
    const listText = await listRes.text();
    assert.ok(!listText.includes("token_hash") && !listText.includes("tokenHash"));
    assert.ok(!listText.includes(rawResetToken));
    const listBody = JSON.parse(listText) as {
      passwordResets: Array<{ id: string; status: string }>;
    };
    assert.equal(listBody.passwordResets.find((r) => r.id === highTtl.resetId)?.status, "used");
    assert.equal(listBody.passwordResets.find((r) => r.id === lowTtl.resetId)?.status, "revoked");

    // Revoking already-used token returns 409
    const revokeUsed = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ resetId: highTtl.resetId }),
      }),
      h.env,
    );
    assert.equal(revokeUsed.status, 409);

    // Replay of used reset link or cookie fails with 403
    const replayGet = await worker.fetch(new Request(highTtl.resetUrl), h.env);
    assert.equal(replayGet.status, 403);
    const replayPost = await worker.fetch(
      new Request("https://auth.example.org/api/auth/password-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-csrf=${encodeURIComponent(csrf)}; __Host-pw_reset=${encodeURIComponent(rawResetToken)}`,
          "CF-Connecting-IP": "198.51.100.4",
        },
        body: JSON.stringify({ newPassword: "AnotherValidPassword!2026" }),
      }),
      h.env,
    );
    assert.equal(replayPost.status, 403);

    // Old password fails TOTP login, new password succeeds
    const loginPage = await worker.fetch(new Request("https://auth.example.org/login"), h.env);
    const loginJar = mergeCookies({}, loginPage);
    const loginCsrf = loginJar["__Host-csrf"] ?? "";
    const totpCode = await computeTotp(h.totpSecretBytes, Date.now(), 30, 6, "SHA-1");
    const oldLogin = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": loginCsrf,
          Cookie: cookieHeader(loginJar),
          "CF-Connecting-IP": "198.51.100.5",
        },
        body: JSON.stringify({ identifier: "alice@example.org", password: h.oldPassword, code: totpCode }),
      }),
      h.env,
    );
    assert.equal(oldLogin.status, 401);

    const newLogin = await worker.fetch(
      new Request("https://auth.example.org/api/auth/totp/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": loginCsrf,
          Cookie: cookieHeader(loginJar),
          "CF-Connecting-IP": "198.51.100.6",
        },
        body: JSON.stringify({ identifier: "alice@example.org", password: newPassword, code: totpCode }),
      }),
      h.env,
    );
    assert.equal(newLogin.status, 200);
  });

  it("handles revocation, expiry, disabled user, account password change cleanup, OTC returnTo, and rate limiting", async () => {
    const h = await createResetTestHarness();

    // Missing & unknown resetId on revoke -> 400 / 404
    const badRevoke = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      h.env,
    );
    assert.equal(badRevoke.status, 400);

    const missingRevoke = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ resetId: "does-not-exist" }),
      }),
      h.env,
    );
    assert.equal(missingRevoke.status, 404);

    // Issue token, revoke it, confirm idempotency & rejection on GET/POST
    const r1 = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/admin/password-resets", {
          method: "POST",
          headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", ttlMinutes: 30 }),
        }),
        h.env,
      )
    ).json()) as { resetId: string; resetUrl: string };
    const revoke1 = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ resetId: r1.resetId }),
      }),
      h.env,
    );
    assert.equal(revoke1.status, 200);
    assert.equal(((await revoke1.json()) as { ok: boolean }).ok, true);

    const revoke1Repeat = await worker.fetch(
      new Request("https://auth.example.org/api/admin/password-resets/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ resetId: r1.resetId }),
      }),
      h.env,
    );
    assert.equal(revoke1Repeat.status, 200);
    assert.equal(((await revoke1Repeat.json()) as { alreadyRevoked: boolean }).alreadyRevoked, true);

    const revokedGet = await worker.fetch(new Request(r1.resetUrl), h.env);
    assert.equal(revokedGet.status, 403);

    // Issue token and expire it
    const r2 = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/admin/password-resets", {
          method: "POST",
          headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", ttlMinutes: 30 }),
        }),
        h.env,
      )
    ).json()) as { resetId: string; resetUrl: string };
    await h.db
      .prepare("UPDATE password_reset_tokens SET expires_at = ? WHERE id = ?")
      .bind(Math.floor(Date.now() / 1000) - 5, r2.resetId)
      .run();
    const expiredGet = await worker.fetch(new Request(r2.resetUrl), h.env);
    assert.equal(expiredGet.status, 403);

    const listRes = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/admin/password-resets", {
          headers: { Authorization: `Bearer ${h.adminToken}` },
        }),
        h.env,
      )
    ).json()) as { passwordResets: Array<{ id: string; status: string }> };
    assert.equal(listRes.passwordResets.find((r) => r.id === r1.resetId)?.status, "revoked");
    assert.equal(listRes.passwordResets.find((r) => r.id === r2.resetId)?.status, "expired");

    // Normal password change revokes pending reset tokens
    const r3 = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/admin/password-resets", {
          method: "POST",
          headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", ttlMinutes: 30 }),
        }),
        h.env,
      )
    ).json()) as { resetId: string; resetUrl: string };
    const now = Math.floor(Date.now() / 1000);
    const ssoTok = randomToken(32);
    const csrf = randomToken(32);
    await h.db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', '[\"pwd\",\"otp\"]', ?, ?, ?)",
      )
      .bind("sess-pw-change", await sha256Hex(ssoTok), h.userId, now, now + 3600, new Date().toISOString())
      .run();
    const pwChangeRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader({ "__Host-sso_sess": ssoTok, "__Host-csrf": csrf }),
        },
        body: JSON.stringify({
          currentPassword: h.oldPassword,
          newPassword: "UpdatedViaAccount!2026",
        }),
      }),
      h.env,
    );
    assert.equal(pwChangeRes.status, 200);
    const r3AfterPwChange = await worker.fetch(new Request(r3.resetUrl), h.env);
    assert.equal(r3AfterPwChange.status, 403);

    // Disabling user after token issuance blocks GET and POST
    const r4 = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/admin/password-resets", {
          method: "POST",
          headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", ttlMinutes: 30 }),
        }),
        h.env,
      )
    ).json()) as { resetId: string; resetUrl: string };
    const r4Token = new URL(r4.resetUrl).searchParams.get("token") ?? "";
    await h.db.prepare("UPDATE users SET status = 'disabled' WHERE id = ?").bind(h.userId).run();
    assert.equal((await worker.fetch(new Request(r4.resetUrl), h.env)).status, 403);
    assert.equal(
      (
        await worker.fetch(
          new Request("https://auth.example.org/api/auth/password-reset", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrf,
              Cookie: cookieHeader({ "__Host-csrf": csrf, "__Host-pw_reset": r4Token }),
              "CF-Connecting-IP": "198.51.100.50",
            },
            body: JSON.stringify({ newPassword: "ShouldNotSucceed!2026" }),
          }),
          h.env,
        )
      ).status,
      403,
    );
    await h.db.prepare("UPDATE users SET status = 'active' WHERE id = ?").bind(h.userId).run();

    // Untrusted OTC login with returnTo: "/reset-password" redirects to "/"
    const otcCode = generateOneTimeCode();
    await h.db
      .prepare(
        `INSERT INTO one_time_codes (
           id, code_hash, code_prefix, user_id, label, code_ttl_seconds, session_ttl_seconds, expires_at, created_at
         ) VALUES (?, ?, ?, ?, 'test', 300, 900, ?, ?)`,
      )
      .bind("otc-r1", await sha256Hex(normalizeOneTimeCode(otcCode)), otcCode.slice(0, 4), h.userId, now + 300, new Date().toISOString())
      .run();
    const otcRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/otc/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-csrf=${encodeURIComponent(csrf)}`,
          "CF-Connecting-IP": "198.51.100.60",
        },
        body: JSON.stringify({ code: otcCode, returnTo: "/reset-password" }),
      }),
      h.env,
    );
    assert.equal(otcRes.status, 200);
    assert.equal(((await otcRes.json()) as { redirectTo: string }).redirectTo, "/");

    // IP rate limit triggers 429 on repeated POST /api/auth/password-reset attempts
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      const res = await worker.fetch(
        new Request("https://auth.example.org/api/auth/password-reset", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
            Cookie: `__Host-csrf=${encodeURIComponent(csrf)}`,
            "CF-Connecting-IP": "203.0.113.99",
          },
          body: JSON.stringify({ newPassword: "AnotherPassword!2026" }),
        }),
        h.env,
      );
      statuses.push(res.status);
      if (i === 10) {
        assert.ok(res.headers.get("Retry-After"));
      }
    }
    assert.equal(statuses.slice(0, 10).every((s) => s === 403), true);
    assert.equal(statuses[10], 429);
  });
});

describe("sso-admin password-resets CLI integration", () => {
  it("supports create, singular alias, list, revoke, mode 0600 output, secret redaction, and pre-flight validation", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "sso-admin-pw-reset-"));
    const tokenFile = join(tmpDir, "admin-token.txt");
    const adminToken = "test-admin-bearer-token-123456";
    writeFileSync(tokenFile, `${adminToken}\n`, { mode: 0o600 });

    const requests: Array<{ method: string; url: string; auth: string | undefined; body: string }> = [];
    const mockResetUrl = "https://auth.example.org/reset-password?token=super-secret-reset-token-value";
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += String(chunk);
      });
      req.on("end", () => {
        requests.push({
          method: req.method ?? "",
          url: req.url ?? "",
          auth: req.headers.authorization,
          body,
        });
        res.setHeader("Content-Type", "application/json");
        if (req.method === "POST" && req.url === "/api/admin/password-resets") {
          res.statusCode = 201;
          res.end(
            JSON.stringify({
              resetId: "reset-id-123",
              userId: "user-id-456",
              email: "alice@example.org",
              resetUrl: mockResetUrl,
              ttlMinutes: 30,
              expiresAt: 1800003600,
            }),
          );
          return;
        }
        if (req.method === "GET" && req.url?.startsWith("/api/admin/password-resets")) {
          res.statusCode = 200;
          res.end(
            JSON.stringify({
              passwordResets: [{ id: "reset-id-123", userId: "user-id-456", status: "pending" }],
            }),
          );
          return;
        }
        if (req.method === "POST" && req.url === "/api/admin/password-resets/revoke") {
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true, resetId: "reset-id-123", revokedAt: "2026-12-20T00:00:00Z" }));
          return;
        }
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "Not found" }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");
    const cliEnv = {
      SSO_BASE_URL: `http://127.0.0.1:${addr.port}`,
      SSO_ADMIN_TOKEN_FILE: tokenFile,
    };

    try {
      // Pre-flight validation fails BEFORE issuing any HTTP request
      const missingOut = await runCli(["password-resets", "create", "--email", "alice@example.org"], cliEnv);
      assert.notEqual(missingOut.code, 0);
      assert.match(missingOut.stderr, /--out/);

      const missingTarget = await runCli(["password-resets", "create", "--out", join(tmpDir, "a.txt")], cliEnv);
      assert.notEqual(missingTarget.code, 0);
      assert.match(missingTarget.stderr, /--email or --user-id/);

      const badTtl = await runCli(
        ["password-resets", "create", "--email", "alice@example.org", "--ttl-minutes", "0", "--out", join(tmpDir, "b.txt")],
        cliEnv,
      );
      assert.notEqual(badTtl.code, 0);
      assert.match(badTtl.stderr, /--ttl-minutes/);

      const nanTtl = await runCli(
        ["password-resets", "create", "--email", "alice@example.org", "--ttl-minutes", "abc", "--out", join(tmpDir, "c.txt")],
        cliEnv,
      );
      assert.notEqual(nanTtl.code, 0);
      assert.match(nanTtl.stderr, /--ttl-minutes/);

      assert.equal(requests.length, 0, "invalid invocations must fail before calling Admin API");

      // create (plural)
      const outPath = join(tmpDir, "reset-url.txt");
      const createRes = await runCli(
        ["password-resets", "create", "--email", "alice@example.org", "--ttl-minutes", "30", "--out", outPath],
        cliEnv,
      );
      assert.equal(createRes.code, 0, createRes.stderr);
      assert.ok(!createRes.stdout.includes(mockResetUrl), "stdout must never include resetUrl");
      assert.ok(!createRes.stdout.includes("super-secret-reset-token-value"), "stdout must never include raw token");
      assert.equal(readFileSync(outPath, "utf8"), `${mockResetUrl}\n`);
      assert.equal(statSync(outPath).mode & 0o777, 0o600);
      const createMeta = JSON.parse(createRes.stdout) as {
        resetId: string;
        userId: string;
        email: string;
        ttlMinutes: number;
        expiresAt: number;
        writtenTo: string;
      };
      assert.equal(createMeta.resetId, "reset-id-123");
      assert.equal(createMeta.writtenTo, outPath);
      assert.equal(requests[0]?.auth, `Bearer ${adminToken}`);
      assert.deepEqual(JSON.parse(requests[0]?.body ?? "{}"), {
        ttlMinutes: 30,
        email: "alice@example.org",
      });

      // create (singular alias)
      const aliasOutPath = join(tmpDir, "reset-alias.txt");
      const aliasRes = await runCli(
        ["password-reset", "create", "--user-id", "user-id-456", "--out", aliasOutPath],
        cliEnv,
      );
      assert.equal(aliasRes.code, 0, aliasRes.stderr);
      assert.equal(readFileSync(aliasOutPath, "utf8"), `${mockResetUrl}\n`);
      assert.equal(statSync(aliasOutPath).mode & 0o777, 0o600);
      assert.deepEqual(JSON.parse(requests[1]?.body ?? "{}"), {
        ttlMinutes: 60,
        userId: "user-id-456",
      });

      // list with --user-id
      const listRes = await runCli(["password-resets", "list", "--user-id", "user-id-456"], cliEnv);
      assert.equal(listRes.code, 0, listRes.stderr);
      assert.equal(requests[2]?.method, "GET");
      assert.equal(requests[2]?.url, "/api/admin/password-resets?userId=user-id-456");
      const listData = JSON.parse(listRes.stdout) as { passwordResets: Array<{ id: string }> };
      assert.equal(listData.passwordResets[0]?.id, "reset-id-123");

      // revoke
      const revokeRes = await runCli(["password-resets", "revoke", "--id", "reset-id-123"], cliEnv);
      assert.equal(revokeRes.code, 0, revokeRes.stderr);
      assert.equal(requests[3]?.method, "POST");
      assert.equal(requests[3]?.url, "/api/admin/password-resets/revoke");
      assert.deepEqual(JSON.parse(requests[3]?.body ?? "{}"), { resetId: "reset-id-123" });
    } finally {
      server.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
