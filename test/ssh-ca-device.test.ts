import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  encryptSecret,
  hashPassword,
  randomToken,
  sha256Hex,
  verifyJwtEs256,
  type EcJwk,
} from "../src/crypto.ts";
import {
  buildOpenSshKrl,
  computeOpenSshFingerprint,
  formatOpenSshEd25519Pubkey,
  normalizeUserCode,
  resolveAuthorizedPrincipals,
  resolveTargetUserPrincipals,
} from "../src/ssh-ca.ts";
import { base32Encode, computeTotp } from "../src/totp.ts";
import type {
  AuthCoordinatorNamespace,
  AuthCoordinatorStub,
  D1DatabaseLike,
  D1PreparedStatementLike,
  Env,
  SshAgentLinkCreateInput,
  SshLoginSessionCreateInput,
  SshLoginSessionWaitResult,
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
const { AuthCoordinator } = await import("../src/do-limiter.ts");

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
      const sshSessions = new Map<
        string,
        SshLoginSessionCreateInput & {
          status: "pending" | "approved" | "denied" | "consumed";
          resultJson: string | null;
          createdAt: number;
          expiresAt: number;
        }
      >();
      const sshWaiters = new Map<string, Set<() => void>>();
      const sshLinks = new Map<
        string,
        SshAgentLinkCreateInput & {
          status: "pending" | "approved" | "denied" | "consumed";
          resultJson: string | null;
          createdAt: number;
          expiresAt: number;
        }
      >();
      const sshLinkWaiters = new Map<string, Set<() => void>>();
      const notifyMap = (map: Map<string, Set<() => void>>, code: string) => {
        const set = map.get(code);
        if (!set) return;
        map.delete(code);
        for (const fn of set) fn();
      };
      const notifySsh = (code: string) => notifyMap(sshWaiters, code);
      const notifySshLink = (code: string) => notifyMap(sshLinkWaiters, code);
      const inspectSshLink = (code: string): SshLoginSessionWaitResult => {
        const row = sshLinks.get(code);
        if (!row) return { status: "not_found" };
        if (row.expiresAt <= Date.now()) return { status: "expired" };
        if (row.status === "denied") return { status: "denied" };
        if (row.status === "consumed") return { status: "not_found" };
        if (row.status === "approved") {
          const out = row.resultJson;
          row.status = "consumed";
          row.resultJson = null;
          return { status: "approved", resultJson: out };
        }
        return { status: "pending" };
      };
      const inspectSsh = (code: string): SshLoginSessionWaitResult => {
        const row = sshSessions.get(code);
        if (!row) return { status: "not_found" };
        if (row.expiresAt <= Date.now()) return { status: "expired" };
        if (row.status === "denied") return { status: "denied" };
        if (row.status === "consumed") return { status: "not_found" };
        if (row.status === "approved") {
          const out = row.resultJson;
          row.status = "consumed";
          row.resultJson = null;
          return { status: "approved", resultJson: out };
        }
        return { status: "pending" };
      };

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
        async createSshSession(input) {
          const now = Date.now();
          const existing = sshSessions.get(input.code);
          if (existing && existing.expiresAt > now) return false;
          sshSessions.set(input.code, {
            ...input,
            status: "pending",
            resultJson: null,
            createdAt: now,
            expiresAt: now + input.ttlMs,
          });
          return true;
        },
        async getSshSession(code) {
          const row = sshSessions.get(code);
          if (!row) return null;
          return {
            code: row.code,
            routerName: row.routerName,
            targetUser: row.targetUser,
            clientIp: row.clientIp,
            clientVersion: row.clientVersion,
            publicKey: row.publicKey,
            agentId: row.agentId ?? null,
            agentIp: row.agentIp ?? null,
            status: row.expiresAt <= Date.now() ? "expired" : row.status,
            createdAt: row.createdAt,
            expiresAt: row.expiresAt,
          };
        },
        async resolveSshSession(code, decision, resultJson) {
          const row = sshSessions.get(code);
          if (!row || row.expiresAt <= Date.now() || row.status !== "pending") return false;
          row.status = decision;
          row.resultJson = decision === "approved" ? resultJson : null;
          notifySsh(code);
          return true;
        },
        async waitSshSession(code, pollTokenHash, waitMs) {
          const row = sshSessions.get(code);
          if (!row) return { status: "not_found" };
          if (row.pollTokenHash !== pollTokenHash) return { status: "unauthorized" };
          const cur = inspectSsh(code);
          if (cur.status !== "pending") return cur;
          const clamped = Math.min(Math.max(Math.floor(waitMs), 0), 20_000, Math.max(0, row.expiresAt - Date.now()));
          if (clamped > 0) {
            await new Promise<void>((resolve) => {
              let done = false;
              const finish = () => {
                if (done) return;
                done = true;
                clearTimeout(timer);
                const set = sshWaiters.get(code);
                if (set) {
                  set.delete(finish);
                  if (set.size === 0) sshWaiters.delete(code);
                }
                resolve();
              };
              const timer = setTimeout(finish, clamped);
              let set = sshWaiters.get(code);
              if (!set) {
                set = new Set();
                sshWaiters.set(code, set);
              }
              set.add(finish);
            });
          }
          return inspectSsh(code);
        },
        async createSshLinkSession(input) {
          const cur = sshLinks.get(input.code);
          if (cur && cur.expiresAt > Date.now()) return false;
          const now = Date.now();
          sshLinks.set(input.code, {
            ...input,
            status: "pending",
            resultJson: null,
            createdAt: now,
            expiresAt: now + input.ttlMs,
          });
          return true;
        },
        async getSshLinkSession(code) {
          const row = sshLinks.get(code);
          if (!row) return null;
          return {
            code: row.code,
            routerName: row.routerName,
            allowedUsersCsv: row.allowedUsersCsv,
            agentIp: row.agentIp,
            status: row.expiresAt <= Date.now() ? "expired" : row.status,
            createdAt: row.createdAt,
            expiresAt: row.expiresAt,
          };
        },
        async resolveSshLinkSession(code, decision, resultJson) {
          const row = sshLinks.get(code);
          if (!row || row.expiresAt <= Date.now() || row.status !== "pending") return false;
          row.status = decision;
          row.resultJson = decision === "approved" ? resultJson : null;
          notifySshLink(code);
          return true;
        },
        async waitSshLinkSession(code, pollTokenHash, waitMs) {
          const row = sshLinks.get(code);
          if (!row) return { status: "not_found" };
          if (row.pollTokenHash !== pollTokenHash) return { status: "unauthorized" };
          const cur = inspectSshLink(code);
          if (cur.status !== "pending") return cur;
          const clamped = Math.min(Math.max(Math.floor(waitMs), 0), 20_000, Math.max(0, row.expiresAt - Date.now()));
          if (clamped > 0) {
            await new Promise<void>((resolve) => {
              let done = false;
              const finish = () => {
                if (done) return;
                done = true;
                clearTimeout(timer);
                const set = sshLinkWaiters.get(code);
                if (set) {
                  set.delete(finish);
                  if (set.size === 0) sshLinkWaiters.delete(code);
                }
                resolve();
              };
              const timer = setTimeout(finish, clamped);
              let set = sshLinkWaiters.get(code);
              if (!set) {
                set = new Set();
                sshLinkWaiters.set(code, set);
              }
              set.add(finish);
            });
          }
          return inspectSshLink(code);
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

async function createSshTestHarness() {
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
  privJwk.kid = "j7n-ssh-test-kid";
  pubJwk.kid = "j7n-ssh-test-kid";

  const sshKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const sshPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", sshKp.privateKey));
  const sshPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", sshKp.publicKey));

  const userKeyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const userPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", userKeyPair.publicKey));
  const userPubOpenSsh = formatOpenSshEd25519Pubkey(userPubRaw, "alice@laptop");

  const adminToken = randomToken(32);
  const sshAgentToken = randomToken(32);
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
    SSH_AGENT_TOKEN_HASH: await sha256Hex(sshAgentToken),
  };

  return { db, coord, env, adminToken, sshAgentToken, encryptionKey, pubJwk, sshPubRaw, userPubOpenSsh };
}

describe("SSH CA principal authorization helpers", () => {
  it("enforces strict group-to-principal mapping and refuses empty/invalid requests", () => {
    assert.deepEqual(resolveAuthorizedPrincipals(["admins", "j7n-access"], "jacob"), {
      ok: true,
      principals: ["j7n-ssh-root", "j7n-ssh-admins", "ubuntu", "jacob"],
      isAdminGrant: true,
    });
    assert.deepEqual(resolveAuthorizedPrincipals(["j7n-access"], "guest"), {
      ok: true,
      principals: ["ubuntu", "guest"],
      isAdminGrant: false,
    });
    assert.equal(resolveAuthorizedPrincipals(["j7n-access"], "guest", ["j7n-ssh-root"]).ok, false);
    assert.equal(resolveAuthorizedPrincipals([], "nobody").ok, false);
    assert.equal(resolveAuthorizedPrincipals(["admins"], "jacob", ["root;id"]).ok, false);
  });
});

describe("RFC 8628 Device Flow + Workers Ed25519 SSH User CA", () => {
  it("handles full device flow (pending, slow_down, deny, approve, consume, expired) and open-redirect rejection", async () => {
    const { db, env, adminToken, encryptionKey, pubJwk } = await createSshTestHarness();

    // Seed admin user with password + TOTP
    const createRes = await worker.fetch(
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
    const { id: userId } = (await createRes.json()) as { id: string };
    const password = "StrongPassword!2026";
    const totpSeed = new TextEncoder().encode("12345678901234567890");
    await db
      .prepare("UPDATE users SET password_hash = ?, totp_secret_enc = ?, totp_enabled = 1 WHERE id = ?")
      .bind(await hashPassword(password), await encryptSecret(base32Encode(totpSeed), encryptionKey), userId)
      .run();

    // Reject unknown/confidential client and invalid scope
    const badClient = await worker.fetch(
      new Request("https://auth.example.org/oauth2/device_authorization", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: "unknown" }).toString(),
      }),
      env,
    );
    assert.equal(badClient.status, 401);

    // Start device authorization for public CLI client j7n-ssh-cli
    const startRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/device_authorization", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: "j7n-ssh-cli",
          scope: "openid email profile groups ssh:sign",
        }).toString(),
      }),
      env,
    );
    assert.equal(startRes.status, 200);
    const dev = (await startRes.json()) as {
      device_code: string;
      user_code: string;
      verification_uri: string;
      verification_uri_complete: string;
      expires_in: number;
      interval: number;
    };
    assert.match(dev.user_code, /^[BCDFGHJKLMNPQRSTVWXZ23456789]{4}-[BCDFGHJKLMNPQRSTVWXZ23456789]{4}$/);
    assert.equal(dev.expires_in, 300);
    assert.equal(dev.interval, 5);
    assert.equal(dev.verification_uri, "https://auth.example.org/device");
    assert.ok(dev.verification_uri_complete.includes(encodeURIComponent(dev.user_code)));

    // First poll -> authorization_pending
    const pollBody = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: dev.device_code,
      client_id: "j7n-ssh-cli",
    }).toString();
    const poll1 = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: pollBody,
      }),
      env,
    );
    assert.equal(poll1.status, 400);
    assert.equal(((await poll1.json()) as { error: string }).error, "authorization_pending");

    // Immediate second poll -> slow_down
    const poll2 = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: pollBody,
      }),
      env,
    );
    assert.equal(poll2.status, 400);
    assert.equal(((await poll2.json()) as { error: string }).error, "slow_down");

    // Unauthenticated GET /device redirects to /login?return_to=...
    const unauthDev = await worker.fetch(
      new Request(dev.verification_uri_complete),
      env,
    );
    assert.equal(unauthDev.status, 302);
    assert.equal(
      unauthDev.headers.get("Location"),
      `/login?return_to=${encodeURIComponent(`/device?code=${encodeURIComponent(dev.user_code)}`)}`,
    );

    // Open-redirect rejection on /login?return_to=https://evil.example
    const evilLogin = await worker.fetch(
      new Request("https://auth.example.org/login?return_to=https://evil.example/steal"),
      env,
    );
    assert.equal(evilLogin.status, 200);
    const evilHtml = await evilLogin.text();
    assert.ok(!evilHtml.includes("https://evil.example"));
    let jar = mergeCookies({}, evilLogin);
    const csrf = jar["__Host-csrf"] ?? "";

    // Authenticate with TOTP and verify evil returnTo becomes /account
    const code1 = await computeTotp(totpSeed, Date.now(), 30, 6);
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
          code: code1,
          returnTo: "https://evil.example/phish",
        }),
      }),
      env,
    );
    assert.equal(loginRes.status, 200);
    const loginJson = (await loginRes.json()) as { redirectTo: string };
    assert.equal(loginJson.redirectTo, "/account");
    jar = mergeCookies(jar, loginRes);

    // Also verify valid relative returnTo passes through
    const devLoginPage = await worker.fetch(
      new Request(`https://auth.example.org/login?return_to=${encodeURIComponent(`/device?code=${dev.user_code}`)}`),
      env,
    );
    assert.ok((await devLoginPage.text()).includes(`data-return-to="/device?code=${dev.user_code}"`));

    // GET /device?code=... with fresh MFA renders 200 w/ strict CSP
    const devPage = await worker.fetch(
      new Request(dev.verification_uri_complete, {
        headers: { Cookie: cookieHeader(jar) },
      }),
      env,
    );
    assert.equal(devPage.status, 200);
    assert.ok((devPage.headers.get("Content-Security-Policy") ?? "").includes("script-src 'self'"));
    assert.ok((await devPage.text()).includes("j7n SSH CLI"));

    // CSRF required on /api/device/approve
    const noCsrfApprove = await worker.fetch(
      new Request("https://auth.example.org/api/device/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookieHeader(jar) },
        body: JSON.stringify({ userCode: dev.user_code }),
      }),
      env,
    );
    assert.equal(noCsrfApprove.status, 403);

    // Approve device code
    const approveRes = await worker.fetch(
      new Request("https://auth.example.org/api/device/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ userCode: dev.user_code.toLowerCase().replace("-", " ") }),
      }),
      env,
    );
    assert.equal(approveRes.status, 200);

    // Backdate last_polled_at by 6s to simulate waiting interval
    await db
      .prepare("UPDATE device_codes SET last_polled_at = ? WHERE user_code_hash = ?")
      .bind(Date.now() - 6000, await sha256Hex(normalizeUserCode(dev.user_code)))
      .run();

    // Poll returns access_token + id_token
    const tokRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: pollBody,
      }),
      env,
    );
    assert.equal(tokRes.status, 200);
    const tokBody = (await tokRes.json()) as {
      access_token: string;
      id_token: string;
      scope: string;
      expires_in: number;
    };
    assert.equal(tokBody.expires_in, 600);
    assert.ok(tokBody.scope.includes("ssh:sign"));
    const verified = await verifyJwtEs256(tokBody.id_token, pubJwk, {
      issuer: "https://auth.example.org",
      audience: "j7n-ssh-cli",
    });
    assert.equal(verified.valid, true);
    assert.deepEqual(verified.payload?.amr, ["pwd", "otp"]);

    // Replay consumed device code -> invalid_grant
    const replayRes = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: pollBody,
      }),
      env,
    );
    assert.equal(replayRes.status, 400);
    assert.equal(((await replayRes.json()) as { error: string }).error, "invalid_grant");

    // Denied flow
    const denyStart = await worker.fetch(
      new Request("https://auth.example.org/oauth2/device_authorization", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: "j7n-ssh-cli" }).toString(),
      }),
      env,
    );
    const devDeny = (await denyStart.json()) as { device_code: string; user_code: string };
    const denyRes = await worker.fetch(
      new Request("https://auth.example.org/api/device/deny", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: cookieHeader(jar),
        },
        body: JSON.stringify({ userCode: devDeny.user_code }),
      }),
      env,
    );
    assert.equal(denyRes.status, 200);
    const denyPoll = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: devDeny.device_code,
          client_id: "j7n-ssh-cli",
        }).toString(),
      }),
      env,
    );
    assert.equal(denyPoll.status, 400);
    assert.equal(((await denyPoll.json()) as { error: string }).error, "access_denied");

    // Expired flow
    const expStart = await worker.fetch(
      new Request("https://auth.example.org/oauth2/device_authorization", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: "j7n-ssh-cli" }).toString(),
      }),
      env,
    );
    const devExp = (await expStart.json()) as { device_code: string; user_code: string };
    await db
      .prepare("UPDATE device_codes SET expires_at = ? WHERE user_code_hash = ?")
      .bind(Math.floor(Date.now() / 1000) - 10, await sha256Hex(normalizeUserCode(devExp.user_code)))
      .run();
    const expPoll = await worker.fetch(
      new Request("https://auth.example.org/oauth2/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: devExp.device_code,
          client_id: "j7n-ssh-cli",
        }).toString(),
      }),
      env,
    );
    assert.equal(expPoll.status, 400);
    assert.equal(((await expPoll.json()) as { error: string }).error, "expired_token");

    // Stale MFA session redirected from /device
    await db
      .prepare("UPDATE sessions SET auth_time = ? WHERE user_id = ?")
      .bind(Math.floor(Date.now() / 1000) - 7200, userId)
      .run();
    const staleDev = await worker.fetch(
      new Request("https://auth.example.org/device", { headers: { Cookie: cookieHeader(jar) } }),
      env,
    );
    assert.equal(staleDev.status, 302);
    assert.ok((staleDev.headers.get("Location") ?? "").startsWith("/login?return_to="));
  });

  it("signs valid OpenSSH Ed25519 certs verified by ssh-keygen -L -f, enforces principals/TTL/fresh MFA, and revokes", async () => {
    const { db, env, adminToken, encryptionKey, sshPubRaw, userPubOpenSsh } =
      await createSshTestHarness();

    const expectedCaFp = await computeOpenSshFingerprint(sshPubRaw);

    // GET /api/ssh/ca.pub
    const caRes = await worker.fetch(new Request("https://auth.example.org/api/ssh/ca.pub"), env);
    assert.equal(caRes.status, 200);
    assert.ok((caRes.headers.get("Content-Type") ?? "").startsWith("text/plain"));
    const caPubText = await caRes.text();
    assert.ok(caPubText.startsWith("ssh-ed25519 "));

    // Create admin & non-admin users
    const adminUserRes = await worker.fetch(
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
    const { id: adminUserId } = (await adminUserRes.json()) as { id: string };

    const guestUserRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/users", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "guest@j7n.moe",
          username: "guest",
          displayName: "Guest",
          groups: ["j7n-access"],
        }),
      }),
      env,
    );
    const { id: guestUserId } = (await guestUserRes.json()) as { id: string };

    // Mint admin SSH cert via admin API & validate with ssh-keygen -L -f
    const mintRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/ssh/mint", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "admin@j7n.moe",
          publicKey: userPubOpenSsh,
          principals: ["j7n-ssh-root"],
          ttlSeconds: 999_999, // clamped to 43200
        }),
      }),
      env,
    );
    assert.equal(mintRes.status, 200);
    const minted = (await mintRes.json()) as {
      serial: number;
      certificate: string;
      principals: string[];
      validAfter: number;
      validBefore: number;
    };
    assert.equal(minted.serial, 1);
    assert.deepEqual(minted.principals, ["j7n-ssh-root"]);
    assert.equal(minted.validBefore - (minted.validAfter + 60), 43_200);

    const tmp = mkdtempSync(join(tmpdir(), "j7n-ssh-cert-test-"));
    try {
      const caPath = join(tmp, "ca.pub");
      const certPath = join(tmp, "id_ed25519-cert.pub");
      writeFileSync(caPath, caPubText);
      writeFileSync(certPath, minted.certificate);
      const caFpOut = execFileSync("ssh-keygen", ["-lf", caPath], { encoding: "utf8" });
      assert.ok(caFpOut.includes(expectedCaFp));
      const certInfo = execFileSync("ssh-keygen", ["-L", "-f", certPath], { encoding: "utf8" });
      assert.ok(certInfo.includes("Type: ssh-ed25519-cert-v01@openssh.com user certificate"));
      assert.ok(certInfo.includes(`Signing CA: ED25519 ${expectedCaFp}`));
      assert.ok(certInfo.includes("Serial: 1"));
      assert.ok(certInfo.includes("j7n-ssh-root"));
      assert.ok(certInfo.includes("permit-pty"));
      assert.ok(certInfo.includes("permit-user-rc"));
      assert.ok(certInfo.includes("permit-agent-forwarding"));
      assert.ok(certInfo.includes("permit-port-forwarding"));
      assert.ok(!certInfo.includes("permit-X11-forwarding"));

      // Non-admin Bearer token signing: only ubuntu/guest allowed, no forwarding extensions
      const guestToken = randomToken(32);
      const now = Math.floor(Date.now() / 1000);
      await db
        .prepare(
          "INSERT INTO access_tokens (id, token_hash, user_id, client_id, scope, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(
          "tok-guest",
          await sha256Hex(guestToken),
          guestUserId,
          "j7n-ssh-cli",
          "openid ssh:sign",
          JSON.stringify(["pwd", "otp"]),
          now,
          now + 600,
          new Date().toISOString(),
        )
        .run();

      const denyRootRes = await worker.fetch(
        new Request("https://auth.example.org/api/ssh/sign", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${guestToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ publicKey: userPubOpenSsh, principals: ["j7n-ssh-root"] }),
        }),
        env,
      );
      assert.equal(denyRootRes.status, 403);

      const guestSignRes = await worker.fetch(
        new Request("https://auth.example.org/api/ssh/sign", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${guestToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ publicKey: userPubOpenSsh, ttlSeconds: 5 }), // clamped to 60
        }),
        env,
      );
      assert.equal(guestSignRes.status, 200);
      const guestCert = (await guestSignRes.json()) as {
        serial: number;
        certificate: string;
        principals: string[];
        validAfter: number;
        validBefore: number;
      };
      assert.equal(guestCert.serial, 2);
      assert.deepEqual(guestCert.principals, ["ubuntu", "guest"]);
      assert.equal(guestCert.validBefore - (guestCert.validAfter + 60), 60);

      const guestCertPath = join(tmp, "guest-cert.pub");
      writeFileSync(guestCertPath, guestCert.certificate);
      const guestInfo = execFileSync("ssh-keygen", ["-L", "-f", guestCertPath], { encoding: "utf8" });
      assert.ok(guestInfo.includes("ubuntu"));
      assert.ok(guestInfo.includes("guest"));
      assert.ok(!guestInfo.includes("j7n-ssh-root"));
      assert.ok(!guestInfo.includes("permit-agent-forwarding"));
      assert.ok(!guestInfo.includes("permit-port-forwarding"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Stale MFA on /api/account/ssh/sign for admin -> 403
    const staleSess = randomToken(32);
    const csrf = randomToken(32);
    await db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind(
        "sess-stale",
        await sha256Hex(staleSess),
        adminUserId,
        JSON.stringify(["pwd", "otp"]),
        Math.floor(Date.now() / 1000) - 7200,
        Math.floor(Date.now() / 1000) + 3600,
        new Date().toISOString(),
      )
      .run();
    const stalePortalSign = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/sign", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-sso_sess=${encodeURIComponent(staleSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
        body: JSON.stringify({ publicKey: userPubOpenSsh }),
      }),
      env,
    );
    assert.equal(stalePortalSign.status, 403);

    // Revoke serial 1 and confirm in /api/ssh/revoked-serials & /api/admin/ssh/certs
    const revRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/ssh/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ serial: 1, reason: "test_complete" }),
      }),
      env,
    );
    assert.equal(revRes.status, 200);

    const revListRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/revoked-serials"),
      env,
    );
    assert.equal(revListRes.status, 200);
    const revList = (await revListRes.json()) as { revokedSerials: number[]; generatedAt: string };
    assert.deepEqual(revList.revokedSerials, [1]);

    const listRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/ssh/certs", {
        headers: { Authorization: `Bearer ${adminToken}` },
      }),
      env,
    );
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { certs: Array<{ serial: number; revokedAt: string | null }> };
    assert.equal(listBody.certs.length, 2);
    assert.ok(listBody.certs.find((c) => c.serial === 1)?.revokedAt);

    // Avoid unused warning for encryptionKey
    assert.ok(encryptionKey.length > 0);
  });
});

describe("Router agent SSH web approval (DO long-poll + least privilege + OTC isolation)", () => {
  it("resolves target user principals strictly by group", () => {
    assert.deepEqual(resolveTargetUserPrincipals(["admins", "j7n-access"], "jacob", "root"), {
      ok: true,
      principals: ["j7n-ssh-root"],
      isAdminGrant: true,
    });
    assert.deepEqual(resolveTargetUserPrincipals(["admins", "j7n-access"], "jacob", "ubuntu"), {
      ok: true,
      principals: ["ubuntu", "j7n-ssh-admins"],
      isAdminGrant: true,
    });
    assert.deepEqual(resolveTargetUserPrincipals(["j7n-access"], "guest", "ubuntu"), {
      ok: true,
      principals: ["ubuntu"],
      isAdminGrant: false,
    });
    assert.equal(resolveTargetUserPrincipals(["j7n-access"], "guest", "root").ok, false);
  });

  it("enforces agent bearer auth (401/503), wakes long-poll immediately on approve, verifies cert with ssh-keygen -L, and blocks re-consume", async () => {
    const { db, env, adminToken, sshAgentToken, userPubOpenSsh } = await createSshTestHarness();

    // 503 when SSH_AGENT_TOKEN_HASH is unset
    const unconfEnv: Env = { ...env, SSH_AGENT_TOKEN_HASH: undefined };
    const unconfRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      unconfEnv,
    );
    assert.equal(unconfRes.status, 503);

    // 401 on missing/wrong bearer
    const noAuthRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      env,
    );
    assert.equal(noAuthRes.status, 401);

    const badAuthRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: "Bearer wrong-token", "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      env,
    );
    assert.equal(badAuthRes.status, 401);

    // Create admin user & fresh trusted MFA session
    const adminCreate = await worker.fetch(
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
    const { id: adminUserId } = (await adminCreate.json()) as { id: string };
    const adminSess = randomToken(32);
    const csrf = randomToken(32);
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind(
        "sess-admin-ssh",
        await sha256Hex(adminSess),
        adminUserId,
        JSON.stringify(["passkey", "hwk"]),
        nowSec,
        nowSec + 3600,
        new Date().toISOString(),
      )
      .run();

    // Start router agent session
    const createSessRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sshAgentToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          routerName: "akld1",
          targetUser: "root",
          clientIp: "198.51.100.42",
          clientVersion: "SSH-2.0-OpenSSH_9.6",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    assert.equal(createSessRes.status, 201);
    const created = (await createSessRes.json()) as {
      code: string;
      url: string;
      pollToken: string;
      expiresIn: number;
    };
    assert.match(created.code, /^[BCDFGHJKLMNPQRSTVWXZ23456789]{4}-[BCDFGHJKLMNPQRSTVWXZ23456789]{4}$/);
    assert.equal(created.url, `https://auth.example.org/ssh/${created.code}`);
    assert.equal(created.expiresIn, 300);

    // GET /ssh/:code redirects when unauthenticated
    const unauthPageRes = await worker.fetch(
      new Request(`https://auth.example.org/ssh/${created.code}`),
      env,
    );
    assert.equal(unauthPageRes.status, 302);
    assert.equal(
      unauthPageRes.headers.get("location"),
      `/login?return_to=${encodeURIComponent(`/ssh/${created.code}`)}`,
    );

    // GET /ssh/:code shows router/account/IP mismatch warning for authenticated browser
    const pageRes = await worker.fetch(
      new Request(`https://auth.example.org/ssh/${created.code}`, {
        headers: {
          "cf-connecting-ip": "203.0.113.99",
          Cookie: `__Host-sso_sess=${encodeURIComponent(adminSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
      }),
      env,
    );
    assert.equal(pageRes.status, 200);
    const pageHtml = await pageRes.text();
    assert.ok(pageHtml.includes("akld1"));
    assert.ok(pageHtml.includes("198.51.100.42"));
    assert.ok(pageHtml.includes("203.0.113.99"));
    assert.ok(pageHtml.includes("alert-warning"));

    // Launch concurrent waitSshSession (5s max) WITHOUT awaiting yet
    const waitStart = Date.now();
    const waitPromise = worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/wait", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sshAgentToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          code: created.code,
          pollToken: created.pollToken,
          waitMs: 5000,
        }),
      }),
      env,
    );

    // Brief yield to ensure waiter is registered before approval
    await new Promise((r) => setTimeout(r, 25));

    const approveRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-sso_sess=${encodeURIComponent(adminSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
        body: JSON.stringify({ code: created.code }),
      }),
      env,
    );
    assert.equal(approveRes.status, 200);

    const waitRes = await waitPromise;
    const elapsedMs = Date.now() - waitStart;
    assert.equal(waitRes.status, 200);
    assert.ok(elapsedMs < 500, `Expected immediate wake-up (<500ms), got ${elapsedMs}ms`);

    const waitBody = (await waitRes.json()) as {
      status: string;
      certificate: string;
      serial: number;
      email: string;
      principals: string[];
      validAfter: number;
      validBefore: number;
    };
    assert.equal(waitBody.status, "approved");
    assert.equal(waitBody.email, "admin@j7n.moe");
    assert.deepEqual(waitBody.principals, ["j7n-ssh-root"]);
    assert.equal(waitBody.validBefore - waitBody.validAfter, 180); // 60s skew + 120s TTL

    // Verify signed certificate using ssh-keygen -L -f
    const tmp = mkdtempSync(join(tmpdir(), "j7n-agent-cert-"));
    try {
      const certFile = join(tmp, "id_ed25519-cert.pub");
      writeFileSync(certFile, waitBody.certificate, "utf8");
      const out = execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      assert.ok(out.includes("Type: ssh-ed25519-cert-v01@openssh.com user certificate"));
      assert.ok(out.includes("host=akld1"));
      assert.ok(out.includes("j7n-ssh-root"));
      assert.ok(out.includes("source-address 127.0.0.1/32,::1/128"));
      assert.ok(out.includes("ip="));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Second wait call must NOT re-consume certificate
    const replayWait = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/wait", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${sshAgentToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          code: created.code,
          pollToken: created.pollToken,
          waitMs: 0,
        }),
      }),
      env,
    );
    assert.equal(replayWait.status, 404);
  });

  it("enforces non-admin least privilege and rejects untrusted OTC sessions", async () => {
    const { db, env, adminToken, sshAgentToken, userPubOpenSsh } = await createSshTestHarness();

    const guestCreate = await worker.fetch(
      new Request("https://auth.example.org/api/admin/users", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "guest@j7n.moe",
          username: "guest",
          displayName: "Guest",
          groups: ["j7n-access"],
        }),
      }),
      env,
    );
    const { id: guestId } = (await guestCreate.json()) as { id: string };
    const guestSess = randomToken(32);
    const otcSess = randomToken(32);
    const csrf = randomToken(32);
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind("sess-guest", await sha256Hex(guestSess), guestId, JSON.stringify(["otp"]), nowSec, nowSec + 3600, new Date().toISOString())
      .run();
    await db
      .prepare(
        "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
      )
      .bind("sess-otc", await sha256Hex(otcSess), guestId, JSON.stringify(["otc"]), nowSec, nowSec + 3600, new Date().toISOString())
      .run();

    // Session targeting root
    const rootSessRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${sshAgentToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          routerName: "mtrl2",
          targetUser: "root",
          clientIp: "198.51.100.10",
          clientVersion: "SSH-2.0-OpenSSH_8.2",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    const rootSess = (await rootSessRes.json()) as { code: string; pollToken: string };

    // Untrusted OTC session redirected on GET /ssh/:code and 403 on POST /api/ssh/web/approve
    const otcGet = await worker.fetch(
      new Request(`https://auth.example.org/ssh/${rootSess.code}`, {
        headers: { Cookie: `__Host-sso_sess=${encodeURIComponent(otcSess)}` },
      }),
      env,
    );
    assert.equal(otcGet.status, 302);
    const otcPost = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-sso_sess=${encodeURIComponent(otcSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
        body: JSON.stringify({ code: rootSess.code }),
      }),
      env,
    );
    assert.equal(otcPost.status, 403);

    // Non-admin guest cannot approve root
    const guestRootApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-sso_sess=${encodeURIComponent(guestSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
        body: JSON.stringify({ code: rootSess.code }),
      }),
      env,
    );
    assert.equal(guestRootApprove.status, 403);

    // Non-admin guest CAN approve ubuntu
    const ubuntuSessRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${sshAgentToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          routerName: "mtrl2",
          targetUser: "ubuntu",
          clientIp: "198.51.100.10",
          clientVersion: "SSH-2.0-OpenSSH_8.2",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    const ubuntuSess = (await ubuntuSessRes.json()) as { code: string; pollToken: string };
    const guestUbuntuApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          Cookie: `__Host-sso_sess=${encodeURIComponent(guestSess)}; __Host-csrf=${encodeURIComponent(csrf)}`,
        },
        body: JSON.stringify({ code: ubuntuSess.code }),
      }),
      env,
    );
    assert.equal(guestUbuntuApprove.status, 200);
    const ubuntuWait = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/wait", {
        method: "POST",
        headers: { Authorization: `Bearer ${sshAgentToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ code: ubuntuSess.code, pollToken: ubuntuSess.pollToken, waitMs: 0 }),
      }),
      env,
    );
    const ubuntuBody = (await ubuntuWait.json()) as { status: string; principals: string[] };
    assert.equal(ubuntuBody.status, "approved");
    assert.deepEqual(ubuntuBody.principals, ["ubuntu"]);
  });

  it("supports interactive SSH agent linking, group sharing, bh-agent principal isolation, owner-removal revocation, and self-service management", async () => {
    const { db, env, adminToken, userPubOpenSsh } = await createSshTestHarness();

    // Create two users: Alice (in team-alpha & j7n-access), Bob (in team-alpha & j7n-access), Carol (in team-beta only)
    const mkUser = async (email: string, username: string, groups: string[]) => {
      const r = await worker.fetch(
        new Request("https://auth.example.org/api/admin/users", {
          method: "POST",
          headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ email, username, displayName: username, groups }),
        }),
        env,
      );
      assert.equal(r.status, 201);
      return ((await r.json()) as { id: string }).id;
    };
    const aliceId = await mkUser("alice@example.org", "alice", ["team-alpha", "j7n-access"]);
    const bobId = await mkUser("bob@example.org", "bob", ["team-alpha", "j7n-access"]);
    const carolId = await mkUser("carol@example.org", "carol", ["team-beta", "j7n-access"]);

    const alphaGroup = await db.prepare("SELECT id FROM groups WHERE name = 'team-alpha'").first<{ id: string }>();
    const betaGroup = await db.prepare("SELECT id FROM groups WHERE name = 'team-beta'").first<{ id: string }>();
    assert.ok(alphaGroup && betaGroup);

    const mkSession = async (userId: string, amr: string[], id: string) => {
      const tok = randomToken(32);
      const nowSec = Math.floor(Date.now() / 1000);
      await db
        .prepare(
          "INSERT INTO sessions (id, token_hash, user_id, purpose, amr_json, auth_time, expires_at, created_at) VALUES (?, ?, ?, 'sso', ?, ?, ?, ?)",
        )
        .bind(id, await sha256Hex(tok), userId, JSON.stringify(amr), nowSec, nowSec + 3600, new Date().toISOString())
        .run();
      return tok;
    };
    const aliceSess = await mkSession(aliceId, ["passkey", "hwk"], "sess-alice-link");
    const bobSess = await mkSession(bobId, ["passkey", "hwk"], "sess-bob-link");
    const carolSess = await mkSession(carolId, ["passkey", "hwk"], "sess-carol-link");
    const otcSess = await mkSession(aliceId, ["otc"], "sess-alice-otc");
    const csrf = randomToken(32);
    const cookieFor = (tok: string) =>
      `__Host-sso_sess=${encodeURIComponent(tok)}; __Host-csrf=${encodeURIComponent(csrf)}`;

    // 1. Agent starts linking flow (no bearer required)
    const startRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/link/start", {
        method: "POST",
        headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.77" },
        body: JSON.stringify({ routerName: "lab-host-1", allowedUsers: ["root", "ubuntu"] }),
      }),
      env,
    );
    assert.equal(startRes.status, 201);
    const startBody = (await startRes.json()) as { code: string; url: string; pollToken: string; expiresIn: number };
    assert.equal(startBody.url, `https://auth.example.org/ssh/link/${startBody.code}`);

    // 2. OTC session rejected on GET /ssh/link/:code and POST /api/ssh/web/link/approve
    const otcLinkGet = await worker.fetch(
      new Request(`https://auth.example.org/ssh/link/${startBody.code}`, {
        headers: { Cookie: cookieFor(otcSess) },
      }),
      env,
    );
    assert.equal(otcLinkGet.status, 302);
    const otcLinkApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/link/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(otcSess) },
        body: JSON.stringify({ code: startBody.code }),
      }),
      env,
    );
    assert.equal(otcLinkApprove.status, 403);

    // 3. Alice views GET /ssh/link/:code and sees team-alpha (not team-beta)
    const linkPage = await worker.fetch(
      new Request(`https://auth.example.org/ssh/link/${startBody.code}`, {
        headers: { Cookie: cookieFor(aliceSess), "cf-connecting-ip": "203.0.113.5" },
      }),
      env,
    );
    assert.equal(linkPage.status, 200);
    const linkHtml = await linkPage.text();
    assert.ok(linkHtml.includes("lab-host-1"));
    assert.ok(linkHtml.includes("team-alpha"));
    assert.ok(!linkHtml.includes("team-beta"));

    // 4. Alice cannot grant access to team-beta (which she does not belong to)
    const badGroupApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/link/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ code: startBody.code, name: "Alice Lab", allowedGroupId: betaGroup.id }),
      }),
      env,
    );
    assert.equal(badGroupApprove.status, 403);

    // 5. Concurrent wait wakes immediately on Alice's owner-only approval
    const waitStart = Date.now();
    const waitPromise = worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/link/wait", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: startBody.code, pollToken: startBody.pollToken, waitMs: 5000 }),
      }),
      env,
    );
    await new Promise((r) => setTimeout(r, 25));
    const okApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/link/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ code: startBody.code, name: "Alice Lab", allowedUsers: "root,ubuntu", allowedGroupId: "" }),
      }),
      env,
    );
    assert.equal(okApprove.status, 200);
    const waitRes = await waitPromise;
    assert.equal(waitRes.status, 200);
    assert.ok(Date.now() - waitStart < 500);
    const linked = (await waitRes.json()) as { status: string; agentId: string; token: string };
    assert.equal(linked.status, "approved");
    assert.match(linked.agentId, /^[a-z2-9]{16}$/);
    assert.ok(linked.token.startsWith("bha_"));

    // Token wiped / single-consume on second wait
    const replay = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/link/wait", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: startBody.code, pollToken: startBody.pollToken, waitMs: 0 }),
      }),
      env,
    );
    assert.equal(replay.status, 404);

    // 6. Disallowed target user rejected by /api/ssh/agent/session
    const disallowedUserRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          routerName: "lab-host-1",
          targetUser: "nobody",
          clientIp: "198.51.100.12",
          clientVersion: "SSH-2.0-OpenSSH_9.6",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    assert.equal(disallowedUserRes.status, 403);

    // 7. Linked agent creates SSH login session for root; Bob (not yet granted) gets 403, Alice approves
    const loginRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          routerName: "lab-host-1",
          targetUser: "root",
          clientIp: "198.51.100.12",
          clientVersion: "SSH-2.0-OpenSSH_9.6",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    assert.equal(loginRes.status, 201);
    const loginSess = (await loginRes.json()) as { code: string; pollToken: string };

    const bobDeniedPrivate = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ code: loginSess.code }),
      }),
      env,
    );
    assert.equal(bobDeniedPrivate.status, 403);

    // Bob also cannot deny Alice's private agent session
    const bobDenyBtn = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/deny", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ code: loginSess.code }),
      }),
      env,
    );
    assert.equal(bobDenyBtn.status, 403);

    // 8. Alice cannot update agent to team-beta, CAN update to team-alpha
    const badUpdate = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/agents/update", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ agentId: linked.agentId, allowedGroupId: betaGroup.id }),
      }),
      env,
    );
    assert.equal(badUpdate.status, 403);

    const goodUpdate = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/agents/update", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ agentId: linked.agentId, allowedGroupId: alphaGroup.id }),
      }),
      env,
    );
    assert.equal(goodUpdate.status, 200);

    // Bob now sees the agent in shared list; Carol does not
    const bobList = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/account/ssh/agents", {
          headers: { Cookie: cookieFor(bobSess) },
        }),
        env,
      )
    ).json()) as { owned: unknown[]; shared: Array<{ id: string }> };
    assert.equal(bobList.owned.length, 0);
    assert.equal(bobList.shared.length, 1);
    assert.equal(bobList.shared[0]?.id, linked.agentId);

    const carolList = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/account/ssh/agents", {
          headers: { Cookie: cookieFor(carolSess) },
        }),
        env,
      )
    ).json()) as { owned: unknown[]; shared: unknown[] };
    assert.equal(carolList.shared.length, 0);

    // Bob is denied root by default until Alice enables allowGroupRoot
    const bobRootDenied = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ code: loginSess.code }),
      }),
      env,
    );
    assert.equal(bobRootDenied.status, 403);

    const enableRootUpdate = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/agents/update", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ agentId: linked.agentId, allowedGroupId: alphaGroup.id, allowGroupRoot: true }),
      }),
      env,
    );
    assert.equal(enableRootUpdate.status, 200);

    // Bob approves login and certificate carries ONLY bh-agent.<id>.root principal
    const bobApprove = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ code: loginSess.code }),
      }),
      env,
    );
    assert.equal(bobApprove.status, 200);
    const certWait = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/ssh/agent/wait", {
          method: "POST",
          headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ code: loginSess.code, pollToken: loginSess.pollToken, waitMs: 0 }),
        }),
        env,
      )
    ).json()) as { status: string; certificate: string; principals: string[] };
    assert.equal(certWait.status, "approved");
    const wantPrincipal = `bh-agent.${linked.agentId}.root`;
    assert.deepEqual(certWait.principals, [wantPrincipal]);

    const tmp = mkdtempSync(join(tmpdir(), "bh-agent-cert-"));
    try {
      const certFile = join(tmp, "id_ed25519-cert.pub");
      writeFileSync(certFile, certWait.certificate, "utf8");
      const out = execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      assert.ok(out.includes(`agent=${linked.agentId}`));
      assert.ok(out.includes(wantPrincipal));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // 9. General /api/account/ssh/sign rejects bh-agent.* principals
    const forgedSign = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/sign", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ publicKey: userPubOpenSsh, principals: [wantPrincipal] }),
      }),
      env,
    );
    assert.equal(forgedSign.status, 403);

    // 10. Removing owner Alice from team-alpha immediately suspends Bob's shared access
    const loginRes2 = (await (
      await worker.fetch(
        new Request("https://auth.example.org/api/ssh/agent/session", {
          method: "POST",
          headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            routerName: "lab-host-1",
            targetUser: "ubuntu",
            clientIp: "198.51.100.12",
            clientVersion: "SSH-2.0-OpenSSH_9.6",
            publicKey: userPubOpenSsh,
          }),
        }),
        env,
      )
    ).json()) as { code: string; pollToken: string };
    await db
      .prepare("DELETE FROM user_groups WHERE user_id = ? AND group_id = ?")
      .bind(aliceId, alphaGroup.id)
      .run();

    const bobAfterOwnerRemoved = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/web/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(bobSess) },
        body: JSON.stringify({ code: loginRes2.code }),
      }),
      env,
    );
    assert.equal(bobAfterOwnerRemoved.status, 403);

    // 11. Alice revokes agent -> immediate 401 on agent /session and /wait
    const revokeRes = await worker.fetch(
      new Request("https://auth.example.org/api/account/ssh/agents/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Cookie: cookieFor(aliceSess) },
        body: JSON.stringify({ agentId: linked.agentId }),
      }),
      env,
    );
    assert.equal(revokeRes.status, 200);

    const postRevokeSess = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/session", {
        method: "POST",
        headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          routerName: "lab-host-1",
          targetUser: "root",
          clientIp: "198.51.100.12",
          clientVersion: "SSH-2.0-OpenSSH_9.6",
          publicKey: userPubOpenSsh,
        }),
      }),
      env,
    );
    assert.equal(postRevokeSess.status, 401);

    const postRevokeWait = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/agent/wait", {
        method: "POST",
        headers: { Authorization: `Bearer ${linked.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ code: loginRes2.code, pollToken: loginRes2.pollToken, waitMs: 0 }),
      }),
      env,
    );
    assert.equal(postRevokeWait.status, 401);
  });

  it("blocks OTC tokens on POST /api/ssh/sign and serves valid binary OpenSSH KRL verified by ssh-keygen -Q", async () => {
    const { db, env, adminToken, userPubOpenSsh } = await createSshTestHarness();
    const nowIso = new Date().toISOString();
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .prepare("INSERT INTO users (id, email, username, display_name, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'active', ?, ?)")
      .bind("u-krl-1", "krl@j7n.moe", "krluser", "KRL User", nowIso, nowIso)
      .run();
    await db
      .prepare("INSERT INTO groups (id, name, description, created_at) VALUES ('g-adm', 'admins', '', ?)")
      .bind(nowIso)
      .run();
    await db
      .prepare("INSERT INTO user_groups (user_id, group_id, created_at) VALUES ('u-krl-1', 'g-adm', ?)")
      .bind(nowIso)
      .run();
    await db
      .prepare(
        "INSERT OR REPLACE INTO oidc_clients (client_id, client_secret_hash, name, redirect_uris_json, require_pkce, token_endpoint_auth_method, allowed_scopes_json, created_at, updated_at) VALUES ('j7n-ssh-cli', 'none', 'CLI', '[]', 0, 'none', '[\"openid\",\"email\",\"profile\",\"groups\",\"ssh:sign\"]', ?, ?)",
      )
      .bind(nowIso, nowIso)
      .run();

    // OTC-authenticated bearer token must be rejected on POST /api/ssh/sign
    const otcToken = randomToken(24);
    await db
      .prepare(
        "INSERT INTO access_tokens (id, token_hash, user_id, client_id, scope, amr_json, auth_time, expires_at, created_at) VALUES ('at-otc', ?, 'u-krl-1', 'j7n-ssh-cli', 'openid ssh:sign', '[\"otc\"]', ?, ?, ?)",
      )
      .bind(await sha256Hex(otcToken), nowSec, nowSec + 600, nowIso)
      .run();
    const otcSignRes = await worker.fetch(
      new Request("https://auth.example.org/api/ssh/sign", {
        method: "POST",
        headers: { Authorization: `Bearer ${otcToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ publicKey: userPubOpenSsh }),
      }),
      env,
    );
    assert.equal(otcSignRes.status, 403);

    // Mint two certs, revoke the first, validate KRL with real ssh-keygen -Q
    const mint = async () => {
      const r = await worker.fetch(
        new Request("https://auth.example.org/api/admin/ssh/mint", {
          method: "POST",
          headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
          body: JSON.stringify({ userId: "u-krl-1", publicKey: userPubOpenSsh, ttlSeconds: 300 }),
        }),
        env,
      );
      assert.equal(r.status, 200);
      return (await r.json()) as { serial: number; certificate: string };
    };
    const cert1 = await mint();
    const cert2 = await mint();

    const revokeRes = await worker.fetch(
      new Request("https://auth.example.org/api/admin/ssh/revoke", {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ serial: cert1.serial, reason: "krl-test" }),
      }),
      env,
    );
    assert.equal(revokeRes.status, 200);

    const krlRes = await worker.fetch(new Request("https://auth.example.org/api/ssh/revoked.krl"), env);
    assert.equal(krlRes.status, 200);
    assert.equal(krlRes.headers.get("Content-Type"), "application/octet-stream");
    const krlBytes = new Uint8Array(await krlRes.arrayBuffer());
    assert.deepEqual(Array.from(krlBytes.slice(0, 8)), [0x53, 0x53, 0x48, 0x4b, 0x52, 0x4c, 0x0a, 0x00]);

    const tmp = mkdtempSync(join(tmpdir(), "bh-krl-test-"));
    try {
      const krlFile = join(tmp, "revoked.krl");
      const c1File = join(tmp, "c1-cert.pub");
      const c2File = join(tmp, "c2-cert.pub");
      writeFileSync(krlFile, krlBytes);
      writeFileSync(c1File, cert1.certificate, "utf8");
      writeFileSync(c2File, cert2.certificate, "utf8");

      // Revoked cert must fail ssh-keygen -Q
      let revokedFailed = false;
      try {
        execFileSync("ssh-keygen", ["-Q", "-f", krlFile, c1File], { encoding: "utf8", stdio: "pipe" });
      } catch (err) {
        const out = `${(err as { stdout?: string }).stdout ?? ""}${(err as { stderr?: string }).stderr ?? ""}`;
        assert.ok(out.includes("REVOKED"), `expected REVOKED output, got: ${out}`);
        revokedFailed = true;
      }
      assert.equal(revokedFailed, true);

      // Active cert must pass ssh-keygen -Q
      const okOut = execFileSync("ssh-keygen", ["-Q", "-f", krlFile, c2File], { encoding: "utf8" });
      assert.ok(okOut.includes("ok"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Empty KRL helper sanity check
    const pubRaw = new Uint8Array(Buffer.from(env.SSH_CA_ED25519_PUB_RAW_B64, "base64"));
    const emptyKrl = buildOpenSshKrl({ caPubkeyRaw: pubRaw, revokedSerials: [] });
    assert.deepEqual(Array.from(emptyKrl.slice(0, 8)), [0x53, 0x53, 0x48, 0x4b, 0x52, 0x4c, 0x0a, 0x00]);
  });

  it("enforces atomic single-consume across concurrent AuthCoordinator waitSshSession & waitSshLinkSession calls", async () => {
    const sqlite = new DatabaseSync(":memory:");
    const sqlShim = {
      exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]) {
        const trimmed = query.trim();
        if (/^(CREATE|ALTER|DELETE|INSERT|UPDATE)\b/i.test(trimmed) && !/\bRETURNING\b/i.test(trimmed)) {
          if (bindings.length === 0) {
            sqlite.exec(trimmed);
          } else {
            sqlite.prepare(trimmed).run(...(bindings as never[]));
          }
          return { toArray: () => [] as T[] };
        }
        const rows = sqlite.prepare(trimmed).all(...(bindings as never[])) as T[];
        return { toArray: () => rows };
      },
    };
    const fakeCtx = { storage: { sql: sqlShim } } as unknown as DurableObjectState;
    const coord = new AuthCoordinator(fakeCtx, {} as Env);

    const pollHash = await sha256Hex("secret-poll-token");
    await coord.createSshSession({
      code: "ABCD1234",
      pollTokenHash: pollHash,
      routerName: "r1",
      targetUser: "root",
      clientIp: "198.51.100.1",
      clientVersion: "SSH-2.0-OpenSSH_9.6",
      publicKey: "ssh-ed25519 AAAA",
      agentIp: "203.0.113.9",
      ttlMs: 60_000,
    });
    const info = await coord.getSshSession("ABCD1234");
    assert.equal(info?.agentIp, "203.0.113.9");
    await coord.resolveSshSession("ABCD1234", "approved", JSON.stringify({ certificate: "cert-once" }));

    const [w1, w2] = await Promise.all([
      coord.waitSshSession("ABCD1234", pollHash, 1000),
      coord.waitSshSession("ABCD1234", pollHash, 1000),
    ]);
    const sshResults = [w1, w2];
    const sshWinner = sshResults.find((r) => r.status === "approved");
    const sshLoser = sshResults.find((r) => r.status === "not_found");
    assert.ok(sshWinner, "expected exactly one approved SSH waiter");
    assert.ok(sshLoser, "expected exactly one not_found SSH waiter");
    assert.equal(sshWinner.resultJson, JSON.stringify({ certificate: "cert-once" }));
    assert.equal(sshLoser.resultJson, undefined);
    const consumedRow = sqlite
      .prepare("SELECT status, result_json FROM ssh_sessions WHERE code = ?")
      .get("ABCD1234") as { status: string; result_json: string | null };
    assert.deepEqual({ ...consumedRow }, { status: "consumed", result_json: null });

    // Also verify sleeping waiter woken by resolveSshSession gets payload and wipes SQLite row
    await coord.createSshSession({
      code: "EFGH5678",
      pollTokenHash: pollHash,
      routerName: "r1",
      targetUser: "ubuntu",
      clientIp: "198.51.100.2",
      clientVersion: "SSH-2.0-OpenSSH_9.6",
      publicKey: "ssh-ed25519 AAAA",
      agentIp: "203.0.113.9",
      ttlMs: 60_000,
    });
    const wakeWaitPromise = coord.waitSshSession("EFGH5678", pollHash, 5000);
    await new Promise((r) => setTimeout(r, 20));
    await coord.resolveSshSession("EFGH5678", "approved", JSON.stringify({ certificate: "cert-woken" }));
    const woken = await wakeWaitPromise;
    assert.equal(woken.status, "approved");
    assert.equal(woken.resultJson, JSON.stringify({ certificate: "cert-woken" }));
    const wokenConsumed = sqlite
      .prepare("SELECT status, result_json FROM ssh_sessions WHERE code = ?")
      .get("EFGH5678") as { status: string; result_json: string | null };
    assert.deepEqual({ ...wokenConsumed }, { status: "consumed", result_json: null });

    await coord.createSshLinkSession({
      code: "WXYZ5678",
      pollTokenHash: pollHash,
      routerName: "r2",
      allowedUsersCsv: "root",
      agentIp: "203.0.113.10",
      ttlMs: 60_000,
    });
    await coord.resolveSshLinkSession("WXYZ5678", "approved", JSON.stringify({ token: "bha_once" }));
    const [lw1, lw2] = await Promise.all([
      coord.waitSshLinkSession("WXYZ5678", pollHash, 1000),
      coord.waitSshLinkSession("WXYZ5678", pollHash, 1000),
    ]);
    const linkResults = [lw1, lw2];
    const linkWinner = linkResults.find((r) => r.status === "approved");
    const linkLoser = linkResults.find((r) => r.status === "not_found");
    assert.ok(linkWinner, "expected exactly one approved link waiter");
    assert.ok(linkLoser, "expected exactly one not_found link waiter");
    assert.equal(linkWinner.resultJson, JSON.stringify({ token: "bha_once" }));
    assert.equal(linkLoser.resultJson, undefined);
    const consumedLinkRow = sqlite
      .prepare("SELECT status, result_json FROM ssh_link_sessions WHERE code = ?")
      .get("WXYZ5678") as { status: string; result_json: string | null };
    assert.deepEqual({ ...consumedLinkRow }, { status: "consumed", result_json: null });
  });
});
