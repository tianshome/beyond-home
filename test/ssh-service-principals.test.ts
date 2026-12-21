import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  ipMatchesCidrs,
  randomToken,
  sha256Base64Url,
  sha256Hex,
  signJwtEs256,
  type EcJwk,
} from "../src/crypto.ts";
import {
  formatOpenSshEd25519Pubkey,
  signOpenSshEd25519UserCert,
} from "../src/ssh-ca.ts";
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
      const kv = new Map<string, { payload: string; expiresAt: number }>();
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
        async storeChallenge(id, payload, ttlMs) {
          kv.set(`ch:${id}`, { payload, expiresAt: Date.now() + ttlMs });
        },
        async consumeChallenge(id) {
          const item = kv.get(`ch:${id}`);
          kv.delete(`ch:${id}`);
          if (!item || item.expiresAt <= Date.now()) return null;
          return item.payload;
        },
        async storeAuthCode(codeHash, payload, ttlMs) {
          kv.set(`ac:${codeHash}`, { payload, expiresAt: Date.now() + ttlMs });
        },
        async consumeAuthCode(codeHash) {
          const item = kv.get(`ac:${codeHash}`);
          kv.delete(`ac:${codeHash}`);
          if (!item || item.expiresAt <= Date.now()) return null;
          return item.payload;
        },
        async recordUniqueNonce(kind, key, ttlMs) {
          const full = `${kind}:${key}`;
          const existing = kv.get(full);
          if (existing && existing.expiresAt > Date.now()) return false;
          kv.set(full, { payload: "1", expiresAt: Date.now() + ttlMs });
          return true;
        },
        async checkAndRecordTotpStep() {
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

async function createHarness() {
  const schemas = [
    "0001_init.sql",
    "0002_ssh_ca.sql",
    "0003_one_time_codes.sql",
    "0004_ssh_agents.sql",
    "0005_security_hardening.sql",
    "0006_password_reset.sql",
    "0007_ssh_service_principals.sql",
  ]
    .map((f) => readFileSync(new URL(`../migrations/${f}`, import.meta.url), "utf8"))
    .join("\n");
  const db = new SqliteD1Mock(schemas);
  const coord = new MemoryCoordinatorNamespace();
  const oidcKp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const privJwk = (await crypto.subtle.exportKey("jwk", oidcKp.privateKey)) as EcJwk;
  const pubJwk = (await crypto.subtle.exportKey("jwk", oidcKp.publicKey)) as EcJwk;
  privJwk.kid = "test-oidc-kid";
  pubJwk.kid = "test-oidc-kid";

  const caKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const caPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", caKp.privateKey));
  const caPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", caKp.publicKey));

  const adminToken = randomToken(32);
  const agentToken = randomToken(32);
  const env: Env = {
    DB: db,
    AUTH_COORDINATOR: coord,
    ISSUER_URL: "https://auth.example.org",
    RP_ID: "auth.example.org",
    RP_NAME: "j7n Zero-Trust SSO",
    OIDC_SIGNING_PRIVATE_JWK: JSON.stringify(privJwk),
    OIDC_SIGNING_PUBLIC_JWK: JSON.stringify(pubJwk),
    SSO_ENCRYPTION_KEY: randomToken(32),
    ADMIN_API_TOKEN_HASH: await sha256Hex(adminToken),
    SSH_CA_ED25519_PKCS8_B64: Buffer.from(caPkcs8).toString("base64"),
    SSH_CA_ED25519_PUB_RAW_B64: Buffer.from(caPubRaw).toString("base64"),
    SSH_AGENT_TOKEN_HASH: await sha256Hex(agentToken),
  };

  async function req(
    path: string,
    opts: {
      method?: string;
      body?: unknown;
      headers?: Record<string, string>;
      ip?: string;
    } = {},
  ) {
    const headers: Record<string, string> = {
      "CF-Connecting-IP": opts.ip ?? "203.0.113.10",
      ...(opts.headers ?? {}),
    };
    let body: string | undefined;
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }
    return worker.fetch(
      new Request(`https://auth.example.org${path}`, {
        method: opts.method ?? "GET",
        headers,
        body,
      }),
      env,
    );
  }

  return { env, db, adminToken, agentToken, caPubRaw, req };
}

async function generateSshPubKeyLine(comment: string): Promise<string> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return formatOpenSshEd25519Pubkey(raw, comment).trim();
}

describe("IP/CIDR matching helper", () => {
  it("matches IPv4, IPv6, and IPv4-mapped IPv6 CIDRs accurately", () => {
    assert.equal(ipMatchesCidrs("203.0.113.10", ["203.0.113.0/24"]), true);
    assert.equal(ipMatchesCidrs("203.0.114.10", ["203.0.113.0/24"]), false);
    assert.equal(ipMatchesCidrs("::ffff:203.0.113.10", ["203.0.113.10/32"]), true);
    assert.equal(ipMatchesCidrs("2001:db8:abcd::42", ["2001:db8::/32"]), true);
    assert.equal(ipMatchesCidrs("2001:db9::1", ["2001:db8::/32"]), false);
    assert.equal(ipMatchesCidrs("127.0.0.1", ["127.0.0.1/32", "::1/128"]), true);
    assert.equal(ipMatchesCidrs("::1", ["127.0.0.1/32", "::1/128"]), true);
  });
});

describe("SSH service principals (private_key_jwt) & agent cert-exchange", () => {
  it("mints least-privilege certs via private_key_jwt, enforces replay/CIDR/principal/binding, exchanges via agent, and revokes immediately", async () => {
    const h = await createHarness();

    // Seed owner admin user
    const userRes = await h.req("/api/admin/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: {
        email: "ops@example.org",
        username: "ops",
        displayName: "Ops",
        groups: ["admins", "j7n-access"],
      },
    });
    assert.equal(userRes.status, 201);

    // Generate ES256 client assertion keypair
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const privJwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as EcJwk;
    const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as EcJwk;
    privJwk.kid = "svc-kid-1";
    pubJwk.kid = "svc-kid-1";

    // Create service principal
    const createRes = await h.req("/api/admin/ssh/service-principals", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: {
        name: "svc-ansible-test",
        email: "ops@example.org",
        authType: "private_key_jwt",
        publicJwk: pubJwk,
        allowedPrincipals: ["j7n-ssh-ansible-routers"],
        maxTtlSeconds: 600,
        allowedCallerCidrs: ["203.0.113.10/32", "2001:db8::/48"],
        certSourceAddress: "203.0.113.10/32,127.0.0.1/32,::1/128,192.0.2.1/32",
        allowPty: false,
        allowPortForwarding: false,
        allowAgentForwarding: false,
        allowUserRc: false,
      },
    });
    assert.equal(createRes.status, 201);
    const createdJson = (await createRes.json()) as {
      servicePrincipal: { id: string; name: string };
    };
    const spId = createdJson.servicePrincipal.id;
    assert.match(spId, /^svc_[a-z2-9]{16}$/);

    const ephemeralPub = await generateSshPubKeyLine("ephem-1");
    const otherPub = await generateSshPubKeyLine("ephem-2");
    const nowSec = Math.floor(Date.now() / 1000);
    const aud = "https://auth.example.org/api/ssh/service/sign";

    const makeAssertion = async (pubLine: string, jti: string, iat = nowSec, exp = nowSec + 60) =>
      signJwtEs256(
        {
          iss: spId,
          sub: spId,
          aud,
          iat,
          exp,
          jti,
          pubkey_sha256: await sha256Base64Url(pubLine.trim()),
        },
        privJwk,
      );

    // 1. Valid mint
    const jti1 = "jti-valid-0001";
    const assertion1 = await makeAssertion(ephemeralPub, jti1);
    const mintRes = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "203.0.113.10",
      body: {
        clientAssertion: assertion1,
        publicKey: ephemeralPub,
        ttlSeconds: 3600, // should be clamped to maxTtlSeconds=600
        runLabel: "cron-nftables",
      },
    });
    assert.equal(mintRes.status, 200);
    const mintJson = (await mintRes.json()) as {
      serial: number;
      certificate: string;
      principals: string[];
      validBefore: number;
      keyId: string;
    };
    assert.deepEqual(mintJson.principals, ["j7n-ssh-ansible-routers"]);
    assert.ok(mintJson.validBefore <= nowSec + 605);
    assert.match(mintJson.keyId, /svc=svc-ansible-test/);
    assert.match(mintJson.keyId, /run=cron-nftables/);

    // Verify cert via ssh-keygen -L -f
    const tmp = mkdtempSync(join(tmpdir(), "j7n-svc-test-"));
    try {
      const certFile = join(tmp, "cert.pub");
      writeFileSync(certFile, mintJson.certificate);
      const inspected = execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      assert.match(inspected, /j7n-ssh-ansible-routers/);
      assert.match(inspected, /source-address 203\.0\.113\.10\/32,127\.0\.0\.1\/32,::1\/128,192\.0\.2\.1\/32/);
      assert.doesNotMatch(inspected, /permit-pty/);
      assert.doesNotMatch(inspected, /permit-user-rc/);
      assert.doesNotMatch(inspected, /permit-port-forwarding/);
      assert.doesNotMatch(inspected, /permit-agent-forwarding/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // 2. Replay same jti -> 401
    const replayRes = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "203.0.113.10",
      body: { clientAssertion: assertion1, publicKey: ephemeralPub },
    });
    assert.equal(replayRes.status, 401);

    // 3. Mismatched pubkey_sha256 -> 401
    const mismatchAssertion = await makeAssertion(ephemeralPub, "jti-mismatch-0002");
    const mismatchRes = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "203.0.113.10",
      body: { clientAssertion: mismatchAssertion, publicKey: otherPub },
    });
    assert.equal(mismatchRes.status, 401);

    // 4. Unauthorized caller CIDR -> 403
    const cidrAssertion = await makeAssertion(ephemeralPub, "jti-badcidr-0003");
    const cidrRes = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "198.51.100.99",
      body: { clientAssertion: cidrAssertion, publicKey: ephemeralPub },
    });
    assert.equal(cidrRes.status, 403);

    // 5. Unauthorized principal -> 403
    const badPrinAssertion = await makeAssertion(ephemeralPub, "jti-badprin-0004");
    const badPrinRes = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "203.0.113.10",
      body: {
        clientAssertion: badPrinAssertion,
        publicKey: ephemeralPub,
        principals: ["j7n-ssh-root"],
      },
    });
    assert.equal(badPrinRes.status, 403);

    // 6. Agent cert-exchange succeeds for matching source-address and root
    const upstreamPub = await generateSshPubKeyLine("upstream-ephem");
    const exRes = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-1",
        targetUser: "root",
        clientIp: "192.0.2.1",
        clientVersion: "SSH-2.0-OpenSSH_9.6",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(exRes.status, 200);
    const exJson = (await exRes.json()) as {
      serial: number;
      parentSerial: number;
      certificate: string;
      principals: string[];
      validBefore: number;
    };
    assert.equal(exJson.parentSerial, mintJson.serial);
    assert.deepEqual(exJson.principals, ["j7n-ssh-ansible-routers"]);
    assert.ok(exJson.validBefore <= mintJson.validBefore);
    const tmp2 = mkdtempSync(join(tmpdir(), "j7n-ex-test-"));
    try {
      const certFile = join(tmp2, "up.pub");
      writeFileSync(certFile, exJson.certificate);
      const inspected = execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      assert.match(inspected, /source-address 127\.0\.0\.1\/32,::1\/128/);
      assert.doesNotMatch(inspected, /permit-pty/);
      assert.doesNotMatch(inspected, /permit-user-rc/);
    } finally {
      rmSync(tmp2, { recursive: true, force: true });
    }

    // 7. cert-exchange rejects wrong source-address
    const badIpEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-1",
        targetUser: "root",
        clientIp: "198.51.100.77",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(badIpEx.status, 403);

    // 8. cert-exchange rejects unauthorized targetUser (ubuntu not allowed by j7n-ssh-ansible-routers)
    const badUserEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-1",
        targetUser: "ubuntu",
        clientIp: "127.0.0.1",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(badUserEx.status, 403);

    // 9. cert-exchange rejects forged cert from wrong CA
    const wrongCaKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const wrongCaPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", wrongCaKp.publicKey));
    const userKp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const userPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", userKp.publicKey));
    const forged = await signOpenSshEd25519UserCert({
      userPubkeyRaw: userPubRaw,
      caPrivateKey: wrongCaKp.privateKey,
      caPubkeyRaw: wrongCaPubRaw,
      serial: BigInt(mintJson.serial),
      keyId: "forged",
      principals: ["j7n-ssh-ansible-routers"],
      ttlSeconds: 300,
    });
    const forgedEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-1",
        targetUser: "root",
        clientIp: "127.0.0.1",
        clientCertificate: forged.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(forgedEx.status, 403);

    // 10. Revoking the service principal immediately blocks BOTH new mints AND cert-exchange of existing certs!
    const revokeSpRes = await h.req("/api/admin/ssh/service-principals/revoke", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: { id: spId },
    });
    assert.equal(revokeSpRes.status, 200);

    const postRevokeEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-1",
        targetUser: "root",
        clientIp: "127.0.0.1",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(postRevokeEx.status, 403);

    const postRevokeAssertion = await makeAssertion(ephemeralPub, "jti-revoked-0005");
    const postRevokeMint = await h.req("/api/ssh/service/sign", {
      method: "POST",
      ip: "203.0.113.10",
      body: { clientAssertion: postRevokeAssertion, publicKey: ephemeralPub },
    });
    assert.equal(postRevokeMint.status, 401);
  });

  it("rejects revoked cert serials in cert-exchange even while service principal remains active", async () => {
    const h = await createHarness();
    await h.req("/api/admin/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: { email: "admin@example.org", username: "admin", displayName: "Admin", groups: ["admins"] },
    });
    const pub = await generateSshPubKeyLine("human-key");
    const mint = await h.req("/api/admin/ssh/mint", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: { email: "admin@example.org", publicKey: pub, principals: ["j7n-ssh-root"], ttlSeconds: 300 },
    });
    assert.equal(mint.status, 200);
    const mintJson = (await mint.json()) as { serial: number; certificate: string };

    const upstreamPub = await generateSshPubKeyLine("upstream-human");
    const okEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-2",
        targetUser: "root",
        clientIp: "203.0.113.5",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(okEx.status, 200);
    // Human cert keeps permit-pty
    const okExJson = (await okEx.json()) as { certificate: string };
    const tmp = mkdtempSync(join(tmpdir(), "j7n-human-ex-"));
    try {
      const certFile = join(tmp, "up.pub");
      writeFileSync(certFile, okExJson.certificate);
      const inspected = execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      assert.match(inspected, /permit-pty/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Revoke serial -> cert-exchange immediately returns 403
    const rev = await h.req("/api/admin/ssh/revoke", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: { serial: mintJson.serial, reason: "test" },
    });
    assert.equal(rev.status, 200);
    const blockedEx = await h.req("/api/ssh/agent/cert-exchange", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.agentToken}` },
      body: {
        routerName: "router-2",
        targetUser: "root",
        clientIp: "203.0.113.5",
        clientCertificate: mintJson.certificate,
        publicKey: upstreamPub,
      },
    });
    assert.equal(blockedEx.status, 403);
  });

  it("supports programmatic and human cert-exchange on linked agents with strict bh-agent isolation and group policy", async () => {
    const h = await createHarness();
    const nowIso = new Date().toISOString();

    const seedUser = async (email: string, username: string, displayName: string, groups: string[]) => {
      const res = await h.req("/api/admin/users", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}` },
        body: { email, username, displayName, groups },
      });
      assert.equal(res.status, 201);
      const row = h.db.db.prepare("SELECT id FROM users WHERE email = ?").get(email) as { id: string };
      return row.id;
    };

    const ownerId = await seedUser("owner@example.org", "owner", "Owner", ["admins", "j7n-access", "ops"]);
    const memberId = await seedUser("member@example.org", "member", "Member", ["ops", "j7n-access"]);
    const outsiderId = await seedUser("outsider@example.org", "outsider", "Outsider", ["j7n-access"]);
    assert.ok(ownerId && memberId && outsiderId);

    const opsGroup = h.db.db.prepare("SELECT id FROM groups WHERE name = ?").get("ops") as { id: string };
    assert.ok(opsGroup?.id);

    const agentA = "abcdefgh23456789";
    const agentB = "jklmnpqr23456789";
    const tokenA = `bha_${randomToken(24)}`;
    const tokenB = `bha_${randomToken(24)}`;
    const insertAgent = async (
      id: string,
      token: string,
      name: string,
      hostname: string,
      allowedUsersCsv: string,
      allowedGroupId: string | null,
      allowGroupRoot: number,
    ) => {
      h.db.db
        .prepare(
          `INSERT INTO ssh_agents (
             id, token_hash, token_prefix, owner_user_id, hostname, name,
             allowed_users_csv, allowed_group_id, allow_group_root, created_by_ip,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          await sha256Hex(token),
          token.slice(0, 10),
          ownerId,
          hostname,
          name,
          allowedUsersCsv,
          allowedGroupId,
          allowGroupRoot,
          "203.0.113.10",
          nowIso,
          nowIso,
        );
    };

    await insertAgent(agentA, tokenA, "Linked A Display", "linked-a", "root,jacob", opsGroup.id, 0);
    await insertAgent(agentB, tokenB, "Linked B Display", "linked-b", "root,ubuntu", null, 0);

    const createSvcAndMint = async (opts: {
      name: string;
      email: string;
      allowedPrincipals: string[];
      runLabel: string;
      ip?: string;
    }) => {
      const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
        "sign",
        "verify",
      ]);
      const privJwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as EcJwk;
      const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as EcJwk;
      privJwk.kid = `${opts.name}-kid`;
      pubJwk.kid = `${opts.name}-kid`;

      const createRes = await h.req("/api/admin/ssh/service-principals", {
        method: "POST",
        headers: { Authorization: `Bearer ${h.adminToken}` },
        body: {
          name: opts.name,
          email: opts.email,
          authType: "private_key_jwt",
          publicJwk: pubJwk,
          allowedPrincipals: opts.allowedPrincipals,
          maxTtlSeconds: 600,
          allowPty: false,
          allowUserRc: false,
          allowPortForwarding: false,
          allowAgentForwarding: false,
        },
      });
      assert.equal(createRes.status, 201);
      const created = (await createRes.json()) as { servicePrincipal: { id: string } };
      const spId = created.servicePrincipal.id;
      const ephemPub = await generateSshPubKeyLine(opts.name);
      const nowSec = Math.floor(Date.now() / 1000);
      const assertion = await signJwtEs256(
        {
          iss: spId,
          sub: spId,
          aud: "https://auth.example.org/api/ssh/service/sign",
          iat: nowSec,
          exp: nowSec + 60,
          jti: `jti-${opts.name}-${randomToken(8)}`,
          pubkey_sha256: await sha256Base64Url(ephemPub.trim()),
        },
        privJwk,
      );
      const mintRes = await h.req("/api/ssh/service/sign", {
        method: "POST",
        ip: opts.ip ?? "203.0.113.20",
        body: {
          clientAssertion: assertion,
          publicKey: ephemPub,
          runLabel: opts.runLabel,
        },
      });
      assert.equal(mintRes.status, 200);
      return (await mintRes.json()) as { serial: number; certificate: string; principals: string[] };
    };

    const exchange = async (bearer: string, routerName: string, targetUser: string, clientCertificate: string) => {
      const upstreamPub = await generateSshPubKeyLine(`up-${routerName}-${targetUser}`);
      return h.req("/api/ssh/agent/cert-exchange", {
        method: "POST",
        headers: { Authorization: `Bearer ${bearer}` },
        body: {
          routerName,
          targetUser,
          clientIp: "203.0.113.50",
          clientVersion: "SSH-2.0-OpenSSH_9.6",
          clientCertificate,
          publicKey: upstreamPub,
        },
      });
    };

    const inspectCert = (certLine: string) => {
      const tmp = mkdtempSync(join(tmpdir(), "j7n-linked-ex-"));
      try {
        const certFile = join(tmp, "up.pub");
        writeFileSync(certFile, certLine);
        return execFileSync("ssh-keygen", ["-L", "-f", certFile], { encoding: "utf8" });
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    };

    // 1. Owner service principal (j7n-ssh-ansible-routers) -> root on agentA
    const ownerAnsibleCert = await createSvcAndMint({
      name: "svc-owner-ansible",
      email: "owner@example.org",
      allowedPrincipals: ["j7n-ssh-ansible-routers"],
      runLabel: "linked-root",
    });
    const ex1 = await exchange(tokenA, "linked-a", "root", ownerAnsibleCert.certificate);
    assert.equal(ex1.status, 200);
    const ex1Json = (await ex1.json()) as { certificate: string; principals: string[]; keyId: string };
    assert.deepEqual(ex1Json.principals, [`bh-agent.${agentA}.root`]);
    assert.match(ex1Json.keyId, new RegExp(`agent=${agentA}`));
    assert.match(ex1Json.keyId, /host=linked-a/);
    const inspected1 = inspectCert(ex1Json.certificate);
    assert.match(inspected1, new RegExp(`bh-agent\\.${agentA}\\.root`));
    assert.match(inspected1, /source-address 127\.0\.0\.1\/32,::1\/128/);
    assert.doesNotMatch(inspected1, /permit-pty/);
    assert.doesNotMatch(inspected1, /j7n-ssh-ansible-routers/);

    // 2. Owner linked-only service principal (root) -> 200 on agentA, 403 on global agent
    const ownerRootLiteralCert = await createSvcAndMint({
      name: "svc-owner-root-lit",
      email: "owner@example.org",
      allowedPrincipals: ["root"],
      runLabel: "linked-only-root",
    });
    const ex2Ok = await exchange(tokenA, "linked-a", "root", ownerRootLiteralCert.certificate);
    assert.equal(ex2Ok.status, 200);
    const ex2OkJson = (await ex2Ok.json()) as { principals: string[] };
    assert.deepEqual(ex2OkJson.principals, [`bh-agent.${agentA}.root`]);
    const ex2Global = await exchange(h.agentToken, "router-global", "root", ownerRootLiteralCert.certificate);
    assert.equal(ex2Global.status, 403);

    // 3. Owner agent-scoped principal (bh-linked.<agentA>.jacob) -> only agentA + jacob
    const ownerScopedCert = await createSvcAndMint({
      name: "svc-owner-scoped",
      email: "owner@example.org",
      allowedPrincipals: [`bh-linked.${agentA}.jacob`],
      runLabel: "scoped-jacob",
    });
    const ex3Ok = await exchange(tokenA, "linked-a", "jacob", ownerScopedCert.certificate);
    assert.equal(ex3Ok.status, 200);
    const ex3OkJson = (await ex3Ok.json()) as { principals: string[] };
    assert.deepEqual(ex3OkJson.principals, [`bh-agent.${agentA}.jacob`]);
    assert.equal((await exchange(tokenA, "linked-a", "root", ownerScopedCert.certificate)).status, 403);
    assert.equal((await exchange(tokenB, "linked-b", "jacob", ownerScopedCert.certificate)).status, 403);
    assert.equal((await exchange(h.agentToken, "router-global", "jacob", ownerScopedCert.certificate)).status, 403);

    // 4. Owner read-only service principal -> 403 for root on agentB, 200 for ubuntu on agentB
    const ownerRoCert = await createSvcAndMint({
      name: "svc-owner-ro",
      email: "owner@example.org",
      allowedPrincipals: ["ubuntu", "j7n-ssh-ansible-ro"],
      runLabel: "ro-check",
    });
    assert.equal((await exchange(tokenB, "linked-b", "root", ownerRoCert.certificate)).status, 403);
    const ex4Ok = await exchange(tokenB, "linked-b", "ubuntu", ownerRoCert.certificate);
    assert.equal(ex4Ok.status, 200);
    const ex4OkJson = (await ex4Ok.json()) as { principals: string[] };
    assert.deepEqual(ex4OkJson.principals, [`bh-agent.${agentB}.ubuntu`]);

    // 5. Disallowed OS user (ubuntu on agentA where allowed_users_csv = "root,jacob") -> 403
    assert.equal((await exchange(tokenA, "linked-a", "ubuntu", ownerRoCert.certificate)).status, 403);

    // 6. Group member service principal -> jacob allowed, root blocked while allow_group_root=0, allowed when 1
    const memberSvcCert = await createSvcAndMint({
      name: "svc-member-ops",
      email: "member@example.org",
      allowedPrincipals: ["jacob", "j7n-ssh-ansible-routers"],
      runLabel: "member-ops",
    });
    const ex6Jacob = await exchange(tokenA, "linked-a", "jacob", memberSvcCert.certificate);
    assert.equal(ex6Jacob.status, 200);
    const ex6JacobJson = (await ex6Jacob.json()) as { principals: string[] };
    assert.deepEqual(ex6JacobJson.principals, [`bh-agent.${agentA}.jacob`]);
    assert.equal((await exchange(tokenA, "linked-a", "root", memberSvcCert.certificate)).status, 403);

    h.db.db.prepare("UPDATE ssh_agents SET allow_group_root = 1 WHERE id = ?").run(agentA);
    const ex6Root = await exchange(tokenA, "linked-a", "root", memberSvcCert.certificate);
    assert.equal(ex6Root.status, 200);
    const ex6RootJson = (await ex6Root.json()) as { principals: string[] };
    assert.deepEqual(ex6RootJson.principals, [`bh-agent.${agentA}.root`]);

    // 7. Outsider service principal -> 403 on agentA
    const outsiderSvcCert = await createSvcAndMint({
      name: "svc-outsider",
      email: "outsider@example.org",
      allowedPrincipals: ["j7n-ssh-ansible-routers"],
      runLabel: "outsider",
    });
    assert.equal((await exchange(tokenA, "linked-a", "root", outsiderSvcCert.certificate)).status, 403);

    // 8. Owner human cert (j7n-ssh-root, j7n-ssh-admins) -> succeeds for both root and jacob on agentA
    const humanPub = await generateSshPubKeyLine("owner-human");
    const humanMint = await h.req("/api/admin/ssh/mint", {
      method: "POST",
      headers: { Authorization: `Bearer ${h.adminToken}` },
      body: {
        email: "owner@example.org",
        publicKey: humanPub,
        principals: ["j7n-ssh-root", "j7n-ssh-admins"],
        ttlSeconds: 300,
      },
    });
    assert.equal(humanMint.status, 200);
    const humanMintJson = (await humanMint.json()) as { certificate: string };
    const ex8Root = await exchange(tokenA, "linked-a", "root", humanMintJson.certificate);
    assert.equal(ex8Root.status, 200);
    assert.deepEqual(((await ex8Root.json()) as { principals: string[] }).principals, [
      `bh-agent.${agentA}.root`,
    ]);
    const ex8Jacob = await exchange(tokenA, "linked-a", "jacob", humanMintJson.certificate);
    assert.equal(ex8Jacob.status, 200);
    assert.deepEqual(((await ex8Jacob.json()) as { principals: string[] }).principals, [
      `bh-agent.${agentA}.jacob`,
    ]);

    // 9. Revoking agentA causes cert-exchange to return 401
    h.db.db.prepare("UPDATE ssh_agents SET revoked_at = ? WHERE id = ?").run(new Date().toISOString(), agentA);
    assert.equal((await exchange(tokenA, "linked-a", "root", humanMintJson.certificate)).status, 401);
  });
});


