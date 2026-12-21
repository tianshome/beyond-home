import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  generateOneTimeCode,
  hashPassword,
  isValidNormalizedOneTimeCode,
  normalizeOneTimeCode,
  randomToken,
  sha256Base64Url,
  sha256Hex,
  verifyJwtEs256,
  type EcJwk,
} from "../src/crypto.ts";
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

async function createOtcTestHarness() {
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
  privJwk.kid = "j7n-otc-test-kid";
  pubJwk.kid = "j7n-otc-test-kid";

  const sshKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const sshPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", sshKp.privateKey));
  const sshPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", sshKp.publicKey));

  const adminToken = randomToken(32);
  const encryptionKey = randomToken(32);
  const clientSecret = "otc-test-client-secret-2026";
  const env: Env = {
    DB: db,
    AUTH_COORDINATOR: coord,
    ISSUER_URL: "https://auth.example.org",
    RP_ID: "auth.example.org",
    RP_NAME: "j7n Zero-Trust SSO",
    ACCESS_TEAM_DOMAIN: "access.example.test",
    OIDC_SIGNING_PRIVATE_JWK: JSON.stringify(privJwk),
    OIDC_SIGNING_PUBLIC_JWK: JSON.stringify(pubJwk),
    SSO_ENCRYPTION_KEY: encryptionKey,
    ADMIN_API_TOKEN_HASH: await sha256Hex(adminToken),
    SSH_CA_ED25519_PKCS8_B64: Buffer.from(sshPkcs8).toString("base64"),
    SSH_CA_ED25519_PUB_RAW_B64: Buffer.from(sshPubRaw).toString("base64"),
  };

  // Seed user and OIDC client
  const createUserRes = await worker.fetch(
    new Request("https://auth.example.org/api/admin/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "admin@j7n.moe",
        username: "jacob",
        displayName: "Jacob",
        groups: ["admins", "j7n-access"],
      }),
    }),
    env,
  );
  const { id: userId } = (await createUserRes.json()) as { id: string };
  await db
    .prepare("UPDATE users SET password_hash = ? WHERE id = ?")
    .bind(await hashPassword("TrustedPassphrase!2026"), userId)
    .run();

  const redirectUri = "https://tianshome.cloudflareaccess.com/cdn-cgi/access/callback";
  await worker.fetch(
    new Request("https://auth.example.org/api/admin/clients", {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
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

  // Trusted SSO session + CSRF cookie
  const trustedSessToken = randomToken(32);
  const trustedCsrf = randomToken(32);
  const trustedSessId = "sess-trusted-1";
  const now = Math.floor(Date.now() / 1000);
  await db
    .prepare(
      "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
    )
    .bind(
      trustedSessId,
      await sha256Hex(trustedSessToken),
      userId,
      JSON.stringify(["hwk", "user"]),
      now,
      now + 86_400,
      new Date().toISOString(),
    )
    .run();
  const trustedJar = {
    "__Host-sso_sess": trustedSessToken,
    "__Host-csrf": trustedCsrf,
  };

  // Invite-only enroll session
  const enrollSessToken = randomToken(32);
  await db
    .prepare(
      "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'enroll', ?, ?, ?, ?)",
    )
    .bind(
      "sess-enroll-1",
      await sha256Hex(enrollSessToken),
      userId,
      JSON.stringify(["invite"]),
      now,
      now + 3600,
      new Date().toISOString(),
    )
    .run();
  const enrollJar = {
    "__Host-enroll_sess": enrollSessToken,
    "__Host-csrf": trustedCsrf,
  };

  return {
    db,
    env,
    adminToken,
    userId,
    clientSecret,
    redirectUri,
    pubJwk,
    trustedJar,
    trustedCsrf,
    trustedSessId,
    enrollJar,
  };
}

describe("One-Time Code helpers", () => {
  it("generates unambiguous 12-char OTCs and validates normalized codes", () => {
    const code = generateOneTimeCode();
    assert.match(code, /^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
    const norm = normalizeOneTimeCode(code.toLowerCase().replaceAll("-", " "));
    assert.equal(norm.length, 12);
    assert.equal(isValidNormalizedOneTimeCode(norm), true);
    assert.equal(isValidNormalizedOneTimeCode("SHORT"), false);
    assert.equal(isValidNormalizedOneTimeCode("00001111IIII"), false);
  });
});

describe("One-Time Codes (untrusted device), isolation, remote logout, and Access logout", () => {
  it("enforces trusted-only OTC management, single-use redemption, untrusted isolation, OIDC otc claim, and remote revocation", async () => {
    const h = await createOtcTestHarness();

    // Discovery advertises otc claim
    const disc = (await (
      await worker.fetch(new Request("https://auth.example.org/.well-known/openid-configuration"), h.env)
    ).json()) as { claims_supported: string[] };
    assert.ok(disc.claims_supported.includes("otc"));

    // Unauthenticated & enroll-only sessions MUST NOT create/list OTCs
    const unauthCreate = await worker.fetch(
      new Request("https://auth.example.org/api/account/otc/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: `__Host-csrf=${encodeURIComponent(h.trustedCsrf)}`,
        },
        body: "{}",
      }),
      h.env,
    );
    assert.equal(unauthCreate.status, 403);

    const enrollCreate = await worker.fetch(
      new Request("https://auth.example.org/api/account/otc/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.enrollJar),
        },
        body: "{}",
      }),
      h.env,
    );
    assert.equal(enrollCreate.status, 403);

    // Trusted session generates an OTC with 5m code TTL and 15m session TTL
    const createRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/otc/create", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.trustedJar),
        },
        body: JSON.stringify({
          label: "Hotel Kiosk",
          codeTtlSeconds: 300,
          sessionTtlSeconds: 900,
        }),
      }),
      h.env,
    );
    assert.equal(createRes.status, 200);
    const created = (await createRes.json()) as {
      ok: boolean;
      otc: {
        id: string;
        code: string;
        codePrefix: string;
        label: string;
        codeTtlSeconds: number;
        sessionTtlSeconds: number;
        quickLoginUrl: string;
        qrSvg: string;
      };
    };
    assert.equal(created.ok, true);
    assert.equal(created.otc.label, "Hotel Kiosk");
    assert.equal(created.otc.codeTtlSeconds, 300);
    assert.equal(created.otc.sessionTtlSeconds, 900);
    assert.ok(created.otc.qrSvg.startsWith("<svg "));
    assert.ok(created.otc.quickLoginUrl.startsWith("https://auth.example.org/login?tab=otc#otc="));

    // Listing OTCs masks raw code (prefix only)
    const listRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/otc", {
        headers: { Cookie: cookieHeader(h.trustedJar) },
      }),
      h.env,
    );
    assert.equal(listRes.status, 200);
    const listText = await listRes.text();
    assert.ok(!listText.includes(created.otc.code), "list must never expose raw OTC");
    assert.ok(listText.includes(created.otc.codePrefix));

    // Untrusted browser loads login page & redeems code case/hyphen insensitively
    let untrustedJar = mergeCookies(
      {},
      await worker.fetch(new Request("https://auth.example.org/login?tab=otc"), h.env),
    );
    const untrustedCsrf = untrustedJar["__Host-csrf"] ?? "";
    const verifier = "V1l_1234567890_abcdefghijklmnopqrstuvwxyz0123456789";
    const challenge = await sha256Base64Url(verifier);
    const authParams = new URLSearchParams({
      client_id: "cloudflare-access-tianshome",
      redirect_uri: h.redirectUri,
      response_type: "code",
      scope: "openid email profile groups",
      state: "otc-state",
      nonce: "otc-nonce",
      code_challenge: challenge,
      code_challenge_method: "S256",
    });

    const redeemRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/otc/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": untrustedCsrf,
          Cookie: cookieHeader(untrustedJar),
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: JSON.stringify({
          code: created.otc.code.toLowerCase().replaceAll("-", " "),
          authorizeQuery: authParams.toString(),
        }),
      }),
      h.env,
    );
    assert.equal(redeemRes.status, 200);
    const redeemBody = (await redeemRes.json()) as { ok: boolean; redirectTo: string };
    assert.ok(redeemBody.redirectTo.startsWith("/oauth2/authorize?"));
    untrustedJar = mergeCookies(untrustedJar, redeemRes);
    assert.ok(untrustedJar["__Host-sso_sess"]);

    // Replay same OTC -> 401
    const replayRes = await worker.fetch(
      new Request("https://auth.example.org/api/auth/otc/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": untrustedCsrf,
          Cookie: cookieHeader(untrustedJar),
          "CF-Connecting-IP": "198.51.100.11",
        },
        body: JSON.stringify({ code: created.otc.code }),
      }),
      h.env,
    );
    assert.equal(replayRes.status, 401);

    // Untrusted session completes OIDC flow with otc: "true", amr: ["otc"], and bounded expires_in (~900s)
    const authzRes = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(untrustedJar) },
      }),
      h.env,
    );
    assert.equal(authzRes.status, 302);
    const authCode = new URL(authzRes.headers.get("Location") ?? "").searchParams.get("code") ?? "";
    const tokRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: {
          Authorization: `Basic ${btoa(`cloudflare-access-tianshome:${h.clientSecret}`)}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: authCode,
          redirect_uri: h.redirectUri,
          code_verifier: verifier,
        }).toString(),
      }),
      h.env,
    );
    assert.equal(tokRes.status, 200);
    const tok = (await tokRes.json()) as {
      access_token: string;
      id_token: string;
      expires_in: number;
    };
    assert.ok(tok.expires_in > 800 && tok.expires_in <= 900, `expected ~900s expires_in, got ${tok.expires_in}`);
    const verifiedId = await verifyJwtEs256(tok.id_token, h.pubJwk, {
      issuer: "https://auth.example.org",
      audience: "cloudflare-access-tianshome",
    });
    assert.equal(verifiedId.valid, true);
    assert.equal(verifiedId.payload?.otc, "true");
    assert.deepEqual(verifiedId.payload?.amr, ["otc"]);

    const uiRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/userinfo", {
        headers: { Authorization: `Bearer ${tok.access_token}` },
      }),
      h.env,
    );
    assert.equal(uiRes.status, 200);
    assert.equal(((await uiRes.json()) as { otc: string }).otc, "true");

    // Untrusted session sees warning card on / and NO Manage credentials link
    const homeRes = await worker.fetch(
      new Request("https://auth.example.org/", { headers: { Cookie: cookieHeader(untrustedJar) } }),
      h.env,
    );
    assert.equal(homeRes.status, 200);
    const homeHtml = await homeRes.text();
    assert.ok(homeHtml.includes("Temporary Session (Untrusted Device)"));
    assert.ok(!homeHtml.includes('href="/account"'));
    assert.ok(homeHtml.includes('id="btn-logout-access"'));

    // Untrusted session is strictly blocked from /account, /enroll, /device, and all /api/account/* & /api/device/*
    const acctRes = await worker.fetch(
      new Request("https://auth.example.org/account", { headers: { Cookie: cookieHeader(untrustedJar) } }),
      h.env,
    );
    assert.equal(acctRes.status, 302);
    assert.equal(acctRes.headers.get("Location"), "/");

    const enrollPageRes = await worker.fetch(
      new Request("https://auth.example.org/enroll", { headers: { Cookie: cookieHeader(untrustedJar) } }),
      h.env,
    );
    assert.equal(enrollPageRes.status, 403);

    const devicePageRes = await worker.fetch(
      new Request("https://auth.example.org/device", { headers: { Cookie: cookieHeader(untrustedJar) } }),
      h.env,
    );
    assert.equal(devicePageRes.status, 302);
    assert.ok((devicePageRes.headers.get("Location") ?? "").startsWith("/login?return_to="));

    for (const [path, expected] of [
      ["/api/account/password", 401],
      ["/api/account/webauthn/register/options", 401],
      ["/api/account/totp/begin", 401],
      ["/api/account/ssh/sign", 403],
      ["/api/account/otc/create", 403],
      ["/api/device/approve", 403],
    ] as const) {
      const blocked = await worker.fetch(
        new Request(`https://auth.example.org${path}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": untrustedCsrf,
            Cookie: cookieHeader(untrustedJar),
          },
          body: JSON.stringify({ userCode: "BBBBCCCC" }),
        }),
        h.env,
      );
      assert.equal(blocked.status, expected, `${path} must block untrusted OTC session`);
    }

    // Trusted session sees active_session in OTC list and revokes it remotely
    const listAfter = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/account/otc", {
          headers: { Cookie: cookieHeader(h.trustedJar) },
        }),
        h.env,
      )
    ).json()) as { oneTimeCodes: Array<{ id: string; status: string }> };
    assert.equal(listAfter.oneTimeCodes.find((x) => x.id === created.otc.id)?.status, "active_session");

    const revokeOtcRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/otc/revoke", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.trustedJar),
        },
        body: JSON.stringify({ otcId: created.otc.id }),
      }),
      h.env,
    );
    assert.equal(revokeOtcRes.status, 200);
    assert.equal(((await revokeOtcRes.json()) as { deletedSession: boolean }).deletedSession, true);

    // Revoked untrusted cookie now fails /oauth2/authorize (renders 200 login instead of 302 code)
    const afterRevokeAuthz = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(untrustedJar) },
      }),
      h.env,
    );
    assert.equal(afterRevokeAuthz.status, 200, "revoked OTC session must no longer issue auth codes");

    // Admin OTC create/list/revoke, expiry, and session revocation endpoints
    const adminOtcRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/otc", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "admin@j7n.moe", label: "Admin OTC", codeTtlSeconds: 60, sessionTtlSeconds: 600 }),
      }),
      h.env,
    );
    assert.equal(adminOtcRes.status, 201);
    const adminOtc = (await adminOtcRes.json()) as { otcId: string; code: string };

    // Expire it and confirm 401
    await h.db
      .prepare("UPDATE one_time_codes SET expires_at = ? WHERE id = ?")
      .bind(Math.floor(Date.now() / 1000) - 5, adminOtc.otcId)
      .run();
    const expiredAttempt = await worker.fetch(
      new Request("https://auth.example.org/api/auth/otc/verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": untrustedCsrf,
          Cookie: cookieHeader(untrustedJar),
          "CF-Connecting-IP": "198.51.100.12",
        },
        body: JSON.stringify({ code: adminOtc.code }),
      }),
      h.env,
    );
    assert.equal(expiredAttempt.status, 401);

    // Rate-limit /api/auth/otc/verify by IP (10 allowed, 11th -> 429)
    const rlStatuses: number[] = [];
    for (let i = 0; i < 11; i++) {
      const r = await worker.fetch(
        new Request("https://auth.example.org/api/auth/otc/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": untrustedCsrf,
            Cookie: cookieHeader(untrustedJar),
            "CF-Connecting-IP": "203.0.113.77",
          },
          body: JSON.stringify({ code: generateOneTimeCode() }),
        }),
        h.env,
      );
      rlStatuses.push(r.status);
    }
    assert.equal(rlStatuses.slice(0, 10).every((s) => s === 401), true);
    assert.equal(rlStatuses[10], 429);

    // Revoke other sessions works and refuses deleting current session directly
    const selfRevoke = await worker.fetch(
      new Request("https://auth.example.org/api/account/sessions/revoke", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.trustedJar),
        },
        body: JSON.stringify({ sessionId: h.trustedSessId }),
      }),
      h.env,
    );
    assert.equal(selfRevoke.status, 400);

    const extraSessId = "sess-other-1";
    const extraSessToken = randomToken(32);
    const now = Math.floor(Date.now() / 1000);
    await h.db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind(
        extraSessId,
        await sha256Hex(extraSessToken),
        h.userId,
        JSON.stringify(["otc"]),
        now,
        now + 600,
        new Date().toISOString(),
      )
      .run();
    const revokeOthers = await worker.fetch(
      new Request("https://auth.example.org/api/account/sessions/revoke-others", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.trustedJar),
        },
        body: "{}",
      }),
      h.env,
    );
    assert.equal(revokeOthers.status, 200);
    assert.equal(((await revokeOthers.json()) as { revokedCount: number }).revokedCount, 1);

    // Trusted session still gets otc: "false"
    const trustedAuthz = await worker.fetch(
      new Request(`https://auth.example.org/oauth2/authorize?${authParams.toString()}`, {
        headers: { Cookie: cookieHeader(h.trustedJar) },
      }),
      h.env,
    );
    const trustedCode = new URL(trustedAuthz.headers.get("Location") ?? "").searchParams.get("code") ?? "";
    const trustedTok = (await (
      await worker.fetch(
        new Request("https://auth.example.org/oauth2/token", {
          method: "POST",
          headers: {
            Authorization: `Basic ${btoa(`cloudflare-access-tianshome:${h.clientSecret}`)}`,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: trustedCode,
            redirect_uri: h.redirectUri,
            code_verifier: verifier,
          }).toString(),
        }),
        h.env,
      )
    ).json()) as { id_token: string };
    const trustedId = await verifyJwtEs256(trustedTok.id_token, h.pubJwk, {
      issuer: "https://auth.example.org",
      audience: "cloudflare-access-tianshome",
    });
    assert.equal(trustedId.payload?.otc, "false");
  });

  it("serves GET /logout with strict CSP and supports SSO-only vs SSO+Cloudflare Access logout", async () => {
    const h = await createOtcTestHarness();

    const logoutPage = await worker.fetch(new Request("https://auth.example.org/logout"), h.env);
    assert.equal(logoutPage.status, 200);
    const csp = logoutPage.headers.get("Content-Security-Policy") ?? "";
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(!csp.includes("'unsafe-inline'"));

    const pageJar = mergeCookies({}, logoutPage);
    const csrf = pageJar["__Host-csrf"] ?? "";

    // Default POST /logout returns redirectTo: "/"
    const ssoOnlyLogout = await worker.fetch(
      new Request("https://auth.example.org/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": h.trustedCsrf,
          Cookie: cookieHeader(h.trustedJar),
        },
        body: JSON.stringify({ includeAccess: false }),
      }),
      h.env,
    );
    assert.equal(ssoOnlyLogout.status, 200);
    assert.deepEqual(await ssoOnlyLogout.json(), {
      ok: true,
      redirectTo: "/login?logged_out=1",
      accessLogoutUrl: null,
    });

    // Full logout with includeAccess: true returns bare configured Access logout URL (NO returnTo)
    const accessLogout = await worker.fetch(
      new Request("https://auth.example.org/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(pageJar),
        },
        body: JSON.stringify({ includeAccess: true }),
      }),
      h.env,
    );
    assert.equal(accessLogout.status, 200);
    assert.deepEqual(await accessLogout.json(), {
      ok: true,
      redirectTo: "https://access.example.test/cdn-cgi/access/logout",
      accessLogoutUrl: "https://access.example.test/cdn-cgi/access/logout",
    });

    // Also verify form-encoded include_access=1 redirects 302 directly to Access logout
    const formLogout = await worker.fetch(
      new Request("https://auth.example.org/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: cookieHeader(pageJar),
        },
        body: new URLSearchParams({ csrf_token: csrf, include_access: "1" }).toString(),
      }),
      h.env,
    );
    assert.equal(formLogout.status, 302);
    assert.equal(
      formLogout.headers.get("Location"),
      "https://access.example.test/cdn-cgi/access/logout",
    );

    // When ACCESS_TEAM_DOMAIN is unset, CSP omits external form-action and logout falls back locally
    const envNoAccess: Env = { ...h.env, ACCESS_TEAM_DOMAIN: "" };
    const noAccessPage = await worker.fetch(new Request("https://auth.example.org/logout"), envNoAccess);
    assert.equal(noAccessPage.status, 200);
    const noAccessCsp = noAccessPage.headers.get("Content-Security-Policy") ?? "";
    assert.ok(noAccessCsp.includes("form-action 'self'"));
    assert.ok(!noAccessCsp.includes("cloudflareaccess.com"));
    const noAccessJar = mergeCookies({}, noAccessPage);
    const noAccessCsrf = noAccessJar["__Host-csrf"] ?? "";
    const noAccessLogout = await worker.fetch(
      new Request("https://auth.example.org/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": noAccessCsrf,
          Cookie: cookieHeader(noAccessJar),
        },
        body: JSON.stringify({ includeAccess: true }),
      }),
      envNoAccess,
    );
    assert.equal(noAccessLogout.status, 200);
    assert.deepEqual(await noAccessLogout.json(), {
      ok: true,
      redirectTo: "/login?logged_out=1",
      accessLogoutUrl: null,
    });
  });
});
