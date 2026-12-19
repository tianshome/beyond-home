import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  KNOWN_IDS,
  SECRETS_DIR,
  SNAPSHOT_PATH,
  cfApi,
  cfApiPaginated,
  loadEnvLocal,
  readState,
  redactSecrets,
  writeSecretFile,
  writeState,
} from "./lib.mjs";

async function safeGet(label, fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (err) {
    return {
      ok: false,
      label,
      status: err.status || null,
      error: err.message,
    };
  }
}

function summarizeDns(records) {
  const byType = {};
  const proxiedCount = records.filter((r) => r.proxied).length;
  for (const r of records) {
    byType[r.type] = (byType[r.type] || 0) + 1;
  }
  return {
    total: records.length,
    proxied: proxiedCount,
    unproxied: records.length - proxiedCount,
    by_type: byType,
  };
}

async function generateSecrets() {
  fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(SECRETS_DIR, 0o700);

  const generated = [];
  const reused = [];

  // 1. OIDC ES256 signing keypair
  const signingKeyPath = path.join(SECRETS_DIR, "oidc-signing-key.json");
  let signingKey;
  if (fs.existsSync(signingKeyPath)) {
    signingKey = JSON.parse(fs.readFileSync(signingKeyPath, "utf8"));
    fs.chmodSync(signingKeyPath, 0o600);
    reused.push("oidc-signing-key.json");
  } else {
    const kid = "j7n-sso-2026-12";
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const rawPrivate = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
    const rawPublic = await crypto.subtle.exportKey("jwk", keyPair.publicKey);

    const privateJwk = {
      ...rawPrivate,
      kid,
      alg: "ES256",
      use: "sig",
      key_ops: ["sign"],
    };
    const publicJwk = {
      kty: rawPublic.kty,
      crv: rawPublic.crv,
      x: rawPublic.x,
      y: rawPublic.y,
      kid,
      alg: "ES256",
      use: "sig",
    };

    signingKey = { kid, privateJwk, publicJwk };
    writeSecretFile(
      "oidc-signing-key.json",
      JSON.stringify(signingKey, null, 2) + "\n"
    );
    generated.push("oidc-signing-key.json");
  }

  // 2. SSO encryption key (32 random bytes base64url)
  const encKeyPath = path.join(SECRETS_DIR, "sso-encryption-key.txt");
  let ssoEncryptionKey;
  if (fs.existsSync(encKeyPath)) {
    ssoEncryptionKey = fs.readFileSync(encKeyPath, "utf8").trim();
    fs.chmodSync(encKeyPath, 0o600);
    reused.push("sso-encryption-key.txt");
  } else {
    ssoEncryptionKey = crypto.randomBytes(32).toString("base64url");
    writeSecretFile("sso-encryption-key.txt", ssoEncryptionKey + "\n");
    generated.push("sso-encryption-key.txt");
  }

  // 3. Admin API token + SHA-256 hex digest
  const adminTokenPath = path.join(SECRETS_DIR, "admin-api-token.txt");
  const adminHashPath = path.join(SECRETS_DIR, "admin-api-token.sha256");
  let adminToken;
  if (fs.existsSync(adminTokenPath)) {
    adminToken = fs.readFileSync(adminTokenPath, "utf8").trim();
    fs.chmodSync(adminTokenPath, 0o600);
    reused.push("admin-api-token.txt");
  } else {
    adminToken = crypto.randomBytes(32).toString("base64url");
    writeSecretFile("admin-api-token.txt", adminToken + "\n");
    generated.push("admin-api-token.txt");
  }
  const adminTokenHash = crypto
    .createHash("sha256")
    .update(adminToken, "utf8")
    .digest("hex");
  if (!fs.existsSync(adminHashPath)) {
    writeSecretFile("admin-api-token.sha256", adminTokenHash + "\n");
    generated.push("admin-api-token.sha256");
  } else {
    const existingHash = fs.readFileSync(adminHashPath, "utf8").trim();
    if (existingHash !== adminTokenHash) {
      writeSecretFile("admin-api-token.sha256", adminTokenHash + "\n");
      generated.push("admin-api-token.sha256 (re-synced)");
    } else {
      fs.chmodSync(adminHashPath, 0o600);
      reused.push("admin-api-token.sha256");
    }
  }

  // 4. Cloudflare Access OIDC client credentials
  const oidcClientPath = path.join(SECRETS_DIR, "cf-access-oidc-client.json");
  if (fs.existsSync(oidcClientPath)) {
    fs.chmodSync(oidcClientPath, 0o600);
    reused.push("cf-access-oidc-client.json");
  } else {
    const oidcClient = {
      client_id: "cloudflare-access-tianshome",
      client_secret: crypto.randomBytes(32).toString("base64url"),
    };
    writeSecretFile(
      "cf-access-oidc-client.json",
      JSON.stringify(oidcClient, null, 2) + "\n"
    );
    generated.push("cf-access-oidc-client.json");
  }

  // 5. Worker secrets map for `cf deploy --secrets-file` / Secrets API
  const workerSecrets = {
    OIDC_SIGNING_PRIVATE_JWK: JSON.stringify(signingKey.privateJwk),
    OIDC_SIGNING_PUBLIC_JWK: JSON.stringify(signingKey.publicJwk),
    SSO_ENCRYPTION_KEY: ssoEncryptionKey,
    ADMIN_API_TOKEN_HASH: adminTokenHash,
  };
  writeSecretFile(
    "worker-secrets.json",
    JSON.stringify(workerSecrets, null, 2) + "\n"
  );
  generated.push("worker-secrets.json");

  return { generated, reused, kid: signingKey.kid };
}

async function main() {
  const { accountId } = loadEnvLocal();
  if (accountId !== KNOWN_IDS.accountId) {
    console.warn(
      `Note: .env.local accountId (${accountId}) differs from expected (${KNOWN_IDS.accountId})`
    );
  }

  // Snapshot live state BEFORE making any changes
  console.log("Collecting pre-rollout snapshot...");
  const [
    idpsRes,
    appsRes,
    policiesRes,
    serviceTokensRes,
    tunnelCfgRes,
    dnsMoeRes,
    dnsMeRes,
    workersRes,
    d1ListRes,
  ] = await Promise.all([
    safeGet("idps", () =>
      cfApi(`/accounts/${accountId}/access/identity_providers`)
    ),
    safeGet("apps", () => cfApi(`/accounts/${accountId}/access/apps`)),
    safeGet("policies", () => cfApi(`/accounts/${accountId}/access/policies`)),
    safeGet("service_tokens", () =>
      cfApi(`/accounts/${accountId}/access/service_tokens`)
    ),
    safeGet("pilot_tunnel_config", () =>
      cfApi(
        `/accounts/${accountId}/cfd_tunnel/${KNOWN_IDS.pilotTunnelId}/configurations`
      )
    ),
    safeGet("dns_j7n_moe", () =>
      cfApiPaginated(`/zones/${KNOWN_IDS.zones["j7n.moe"]}/dns_records`)
    ),
    safeGet("dns_j7n_me", () =>
      cfApiPaginated(`/zones/${KNOWN_IDS.zones["j7n.me"]}/dns_records`)
    ),
    safeGet("workers", () => cfApi(`/accounts/${accountId}/workers/scripts`)),
    safeGet("d1_list", () => cfApi(`/accounts/${accountId}/d1/database`)),
  ]);

  const snapshot = {
    captured_at: new Date().toISOString(),
    account_id: accountId,
    auth_domain: KNOWN_IDS.authDomain,
    access: {
      identity_providers: idpsRes.ok
        ? redactSecrets(idpsRes.data.result)
        : idpsRes,
      apps: appsRes.ok ? redactSecrets(appsRes.data.result) : appsRes,
      policies: policiesRes.ok
        ? redactSecrets(policiesRes.data.result)
        : policiesRes,
      service_tokens: serviceTokensRes.ok
        ? redactSecrets(serviceTokensRes.data.result)
        : serviceTokensRes,
    },
    pilot_tunnel: {
      id: KNOWN_IDS.pilotTunnelId,
      name: KNOWN_IDS.pilotTunnelName,
      configuration: tunnelCfgRes.ok
        ? redactSecrets(tunnelCfgRes.data.result)
        : tunnelCfgRes,
    },
    dns: {
      "j7n.moe": dnsMoeRes.ok
        ? {
            zone_id: KNOWN_IDS.zones["j7n.moe"],
            summary: summarizeDns(dnsMoeRes.data),
            records: dnsMoeRes.data.map((r) => ({
              id: r.id,
              type: r.type,
              name: r.name,
              content: r.content,
              proxied: r.proxied,
              ttl: r.ttl,
            })),
          }
        : dnsMoeRes,
      "j7n.me": dnsMeRes.ok
        ? {
            zone_id: KNOWN_IDS.zones["j7n.me"],
            summary: summarizeDns(dnsMeRes.data),
            records: dnsMeRes.data.map((r) => ({
              id: r.id,
              type: r.type,
              name: r.name,
              content: r.content,
              proxied: r.proxied,
              ttl: r.ttl,
            })),
          }
        : dnsMeRes,
    },
    workers: workersRes.ok
      ? workersRes.data.result.map((w) => ({
          id: w.id,
          created_on: w.created_on,
          modified_on: w.modified_on,
          compatibility_date: w.compatibility_date,
        }))
      : workersRes,
    existing_d1_databases: d1ListRes.ok
      ? d1ListRes.data.result.map((d) => ({
          uuid: d.uuid,
          name: d.name,
          created_at: d.created_at,
          version: d.version,
        }))
      : d1ListRes,
  };

  if (!fs.existsSync(SNAPSHOT_PATH)) {
    fs.writeFileSync(SNAPSHOT_PATH, JSON.stringify(snapshot, null, 2) + "\n", {
      mode: 0o644,
    });
    console.log("Wrote pre-rollout snapshot to infra/pre-rollout-snapshot.json");
  } else {
    console.log(
      "Preserving existing infra/pre-rollout-snapshot.json (already exists)"
    );
  }

  // Generate secrets
  console.log("Generating cryptographic material into .secrets/ (0600)...");
  const secretResult = await generateSecrets();
  console.log(
    `Secrets ready: generated=[${secretResult.generated.join(", ")}] reused=[${secretResult.reused.join(", ")}] kid=${secretResult.kid}`
  );

  // Provision D1 database j7n-sso-db idempotently
  console.log("Provisioning D1 database j7n-sso-db...");
  const listRes = await cfApi(
    `/accounts/${accountId}/d1/database?name=j7n-sso-db`
  );
  let db = (listRes.result || []).find((d) => d.name === "j7n-sso-db");
  let d1Action = "reused";
  if (!db) {
    const createRes = await cfApi(`/accounts/${accountId}/d1/database`, {
      method: "POST",
      body: { name: "j7n-sso-db" },
    });
    db = createRes.result;
    d1Action = "created";
  }

  const state = readState();
  state.account_id = accountId;
  state.d1_database_name = db.name;
  state.d1_database_id = db.uuid;
  state.d1_action = d1Action;
  state.oidc_kid = secretResult.kid;
  state.oidc_client_id = "cloudflare-access-tianshome";
  state.worker_name = "j7n-sso-idp";
  state.issuer_url = `https://${process.env.SSO_IDP_DOMAIN?.trim() || "auth.example.org"}`;
  writeState(state);

  console.log("Phase A summary:");
  console.log(`  D1 j7n-sso-db: ${d1Action} uuid=${db.uuid}`);
  console.log(
    `  IdPs existing: ${idpsRes.ok ? idpsRes.data.result.length : `ERROR (${idpsRes.status})`}`
  );
  console.log(
    `  Apps existing: ${appsRes.ok ? appsRes.data.result.length : `ERROR (${appsRes.status})`}`
  );
  console.log(
    `  Policies existing: ${policiesRes.ok ? policiesRes.data.result.length : `ERROR (${policiesRes.status})`}`
  );
  console.log(
    `  Service tokens existing: ${serviceTokensRes.ok ? serviceTokensRes.data.result.length : `ERROR (${serviceTokensRes.status})`}`
  );
  console.log(
    `  Pilot tunnel config: ${tunnelCfgRes.ok ? `OK (${tunnelCfgRes.data.result?.config?.ingress?.length ?? 0} ingress rules)` : `ERROR (${tunnelCfgRes.status})`}`
  );
  console.log(
    `  DNS j7n.moe: ${dnsMoeRes.ok ? dnsMoeRes.data.length : `ERROR (${dnsMoeRes.status})`}`
  );
  console.log(
    `  DNS j7n.me: ${dnsMeRes.ok ? dnsMeRes.data.length : `ERROR (${dnsMeRes.status})`}`
  );
  console.log(
    `  Workers existing: ${workersRes.ok ? workersRes.data.result.map((w) => w.id).join(", ") : `ERROR (${workersRes.status})`}`
  );
}

main().catch((err) => {
  console.error("Phase A failed:", err.message);
  process.exit(1);
});
