import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  INFRA_DIR,
  LOCAL_CONFIG,
  SECRETS_DIR,
  cfApi,
  cfApiPaginated,
  loadEnvLocal,
  readState,
  redactSecrets,
  writeSecretFile,
  writeState,
} from "./lib.mjs";

const TIANSHOME_NET_ZONE_ID = LOCAL_CONFIG.tianshomeNetZoneId;
const IDP_DOMAIN = LOCAL_CONFIG.idpDomain || "auth.example.org";
const CA_COMMENT = `j7n-ssh-user-ca@${IDP_DOMAIN}`;
const SSH_SNAPSHOT_PATH = path.join(INFRA_DIR, "pre-ssh-tunnels-snapshot.json");
const CA_PUB_PATH = path.join(INFRA_DIR, "j7n_user_ca.pub");

const SSH_TUNNEL_TARGETS = LOCAL_CONFIG.sshTunnelTargets;

function sshString(buf) {
  const b = typeof buf === "string" ? Buffer.from(buf, "utf8") : Buffer.from(buf);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

function buildOpenSshEd25519PubLine(rawPubBytes, comment) {
  const wireBlob = Buffer.concat([sshString("ssh-ed25519"), sshString(rawPubBytes)]);
  return `ssh-ed25519 ${wireBlob.toString("base64")} ${comment}\n`;
}

async function ensureSshCaKeypair() {
  fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(SECRETS_DIR, 0o700);

  const caSecretPath = path.join(SECRETS_DIR, "ssh-ca-ed25519.json");
  const workerSecretsPath = path.join(SECRETS_DIR, "worker-secrets.json");
  if (!fs.existsSync(workerSecretsPath)) {
    throw new Error("Missing .secrets/worker-secrets.json — refusing to overwrite");
  }

  let caRecord;
  let action = "reused";
  if (fs.existsSync(caSecretPath)) {
    caRecord = JSON.parse(fs.readFileSync(caSecretPath, "utf8"));
    fs.chmodSync(caSecretPath, 0o600);
  } else {
    const keyPair = await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"]
    );
    const pkcs8Buf = Buffer.from(
      await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)
    );
    const rawPubBuf = Buffer.from(
      await crypto.subtle.exportKey("raw", keyPair.publicKey)
    );
    if (rawPubBuf.length !== 32) {
      throw new Error(`Expected 32-byte raw Ed25519 pubkey, got ${rawPubBuf.length}`);
    }

    const pubLine = buildOpenSshEd25519PubLine(rawPubBuf, CA_COMMENT);
    caRecord = {
      algorithm: "Ed25519",
      comment: CA_COMMENT,
      created_at: new Date().toISOString(),
      pkcs8_b64: pkcs8Buf.toString("base64"),
      pub_raw_b64: rawPubBuf.toString("base64"),
      openssh_pub_line: pubLine.trim(),
    };
    writeSecretFile("ssh-ca-ed25519.json", JSON.stringify(caRecord, null, 2) + "\n");
    action = "created";
  }

  // Write public key file (0644)
  const pubLine = buildOpenSshEd25519PubLine(
    Buffer.from(caRecord.pub_raw_b64, "base64"),
    caRecord.comment || CA_COMMENT
  );
  fs.writeFileSync(CA_PUB_PATH, pubLine, { mode: 0o644 });
  fs.chmodSync(CA_PUB_PATH, 0o644);

  // Verify public key format & get fingerprint with ssh-keygen -lf
  const fpOut = execFileSync("ssh-keygen", ["-lf", CA_PUB_PATH], {
    encoding: "utf8",
  }).trim();

  // Merge into .secrets/worker-secrets.json preserving all 4 existing secrets!
  const workerSecrets = JSON.parse(fs.readFileSync(workerSecretsPath, "utf8"));
  const requiredExisting = [
    "OIDC_SIGNING_PRIVATE_JWK",
    "OIDC_SIGNING_PUBLIC_JWK",
    "SSO_ENCRYPTION_KEY",
    "ADMIN_API_TOKEN_HASH",
  ];
  for (const k of requiredExisting) {
    if (!workerSecrets[k]) {
      throw new Error(`Existing secret ${k} missing from worker-secrets.json!`);
    }
  }
  workerSecrets.SSH_CA_ED25519_PKCS8_B64 = caRecord.pkcs8_b64;
  workerSecrets.SSH_CA_ED25519_PUB_RAW_B64 = caRecord.pub_raw_b64;
  writeSecretFile("worker-secrets.json", JSON.stringify(workerSecrets, null, 2) + "\n");

  return {
    action,
    comment: caRecord.comment || CA_COMMENT,
    fingerprintLine: fpOut,
    workerSecretKeys: Object.keys(workerSecrets).sort(),
  };
}

function insertBeforeCatchAll(ingress, newRule) {
  const copy = structuredClone(ingress);
  const existingIdx = copy.findIndex((r) => r.hostname === newRule.hostname);
  if (existingIdx !== -1) {
    const existing = copy[existingIdx];
    if (existing.service === newRule.service) {
      return { ingress: copy, changed: false, index: existingIdx };
    }
    throw new Error(
      `Refusing to overwrite conflicting ingress rule for ${newRule.hostname}: existing service=${existing.service}, desired=${newRule.service}`
    );
  }
  const catchAllIdx = copy.findIndex(
    (r) => !r.hostname && typeof r.service === "string" && r.service.startsWith("http_status:")
  );
  if (catchAllIdx === -1) {
    throw new Error("Could not locate catch-all http_status rule in tunnel ingress");
  }
  copy.splice(catchAllIdx, 0, newRule);
  return { ingress: copy, changed: true, index: catchAllIdx };
}

function verifyExactPlusOneDiff(before, after, expectedHostname, expectedService) {
  const beforeNoNew = before.filter((r) => r.hostname !== expectedHostname);
  const afterNoNew = after.filter((r) => r.hostname !== expectedHostname);
  if (JSON.stringify(beforeNoNew) !== JSON.stringify(afterNoNew)) {
    throw new Error(`Tunnel diff check failed for ${expectedHostname}: pre-existing rules changed!`);
  }
  const added = after.filter((r) => r.hostname === expectedHostname);
  if (added.length !== 1 || added[0].service !== expectedService) {
    throw new Error(`Tunnel diff check failed for ${expectedHostname}: expected exactly 1 rule with ${expectedService}`);
  }
}

async function main() {
  const { accountId } = loadEnvLocal();

  // 1. Generate Ed25519 SSH User CA keypair & merge into worker-secrets.json
  console.log("Ensuring Ed25519 OpenSSH User CA keypair...");
  const caInfo = await ensureSshCaKeypair();
  console.log(`SSH CA (${caInfo.action}): ${caInfo.fingerprintLine}`);
  console.log(`worker-secrets.json keys (0600): [${caInfo.workerSecretKeys.join(", ")}]`);

  // 2. Snapshot tunnels + tianshome.net DNS before modifying anything
  const snapshotExists = fs.existsSync(SSH_SNAPSHOT_PATH);
  let snapshot;
  if (snapshotExists) {
    snapshot = JSON.parse(fs.readFileSync(SSH_SNAPSHOT_PATH, "utf8"));
    console.log("Preserving existing infra/pre-ssh-tunnels-snapshot.json");
  } else {
    console.log("Capturing pre-ssh-tunnels-snapshot.json...");
    const tunnels = {};
    for (const t of SSH_TUNNEL_TARGETS) {
      const cfg = await cfApi(
        `/accounts/${accountId}/cfd_tunnel/${t.tunnelId}/configurations`
      );
      tunnels[t.tunnelId] = {
        id: t.tunnelId,
        name: t.tunnelName,
        configuration: redactSecrets(cfg.result),
      };
    }
    const dnsRecords = await cfApiPaginated(
      `/zones/${TIANSHOME_NET_ZONE_ID}/dns_records`
    );
    snapshot = {
      captured_at: new Date().toISOString(),
      account_id: accountId,
      zone_tianshome_net: {
        zone_id: TIANSHOME_NET_ZONE_ID,
        total_records: dnsRecords.length,
        existing_ssh_records: dnsRecords
          .filter((r) =>
            SSH_TUNNEL_TARGETS.some((t) => r.name === t.hostname)
          )
          .map((r) => ({
            id: r.id,
            type: r.type,
            name: r.name,
            content: r.content,
            proxied: r.proxied,
            ttl: r.ttl,
          })),
        all_records_names: dnsRecords.map((r) => `${r.type}:${r.name}`),
      },
      tunnels,
    };
    fs.writeFileSync(SSH_SNAPSHOT_PATH, JSON.stringify(snapshot, null, 2) + "\n", {
      mode: 0o644,
    });
    console.log("Wrote infra/pre-ssh-tunnels-snapshot.json");
  }

  // 3. Idempotently add ingress rules & proxied CNAMEs
  const state = readState();
  state.ssh_ca_comment = caInfo.comment;
  state.ssh_ca_fingerprint = caInfo.fingerprintLine;
  state.ssh_ca_pub_path = "infra/j7n_user_ca.pub";
  state.ssh_tunnels = state.ssh_tunnels || {};
  state.ssh_dns_records = state.ssh_dns_records || {};

  for (const t of SSH_TUNNEL_TARGETS) {
    // 3a. Tunnel ingress update
    const curRes = await cfApi(
      `/accounts/${accountId}/cfd_tunnel/${t.tunnelId}/configurations`
    );
    const curConfig = curRes.result.config;
    const snapIngress =
      snapshot.tunnels[t.tunnelId]?.configuration?.config?.ingress ||
      curConfig.ingress;
    const newRule = {
      hostname: t.hostname,
      service: t.service,
      originRequest: {},
    };
    const { ingress: nextIngress, changed, index } = insertBeforeCatchAll(
      curConfig.ingress,
      newRule
    );

    if (changed) {
      const nextConfig = {
        ...structuredClone(curConfig),
        ingress: nextIngress,
      };
      // Guard: preserve warp-routing and every non-target rule verbatim
      verifyExactPlusOneDiff(
        curConfig.ingress,
        nextConfig.ingress,
        t.hostname,
        t.service
      );
      await cfApi(
        `/accounts/${accountId}/cfd_tunnel/${t.tunnelId}/configurations`,
        {
          method: "PUT",
          body: { config: nextConfig },
        }
      );
      console.log(
        `Updated tunnel ${t.tunnelName} (${t.tunnelId}): added rule [${index}] ${t.hostname} -> ${t.service}`
      );
    } else {
      console.log(
        `Tunnel ${t.tunnelName} (${t.tunnelId}) already has ${t.hostname} -> ${t.service} at [${index}]`
      );
    }

    // Re-read to verify exact live state vs snapshot
    const verifyRes = await cfApi(
      `/accounts/${accountId}/cfd_tunnel/${t.tunnelId}/configurations`
    );
    verifyExactPlusOneDiff(
      snapIngress,
      verifyRes.result.config.ingress,
      t.hostname,
      t.service
    );
    const warpUnchanged =
      JSON.stringify(
        snapshot.tunnels[t.tunnelId]?.configuration?.config?.["warp-routing"]
      ) === JSON.stringify(verifyRes.result.config["warp-routing"]);
    if (!warpUnchanged) {
      throw new Error(`warp-routing changed unexpectedly on ${t.tunnelId}`);
    }
    state.ssh_tunnels[t.hostname] = {
      tunnel_id: t.tunnelId,
      tunnel_name: t.tunnelName,
      service: t.service,
      before_ingress_count: snapIngress.length,
      after_ingress_count: verifyRes.result.config.ingress.length,
      added_by_us:
        !snapIngress.some((r) => r.hostname === t.hostname),
      verified_plus_one: true,
      warp_routing_unchanged: true,
    };

    // 3b. DNS CNAME on tianshome.net (proxied: true)
    const dnsList = await cfApi(
      `/zones/${TIANSHOME_NET_ZONE_ID}/dns_records?name=${encodeURIComponent(t.hostname)}`
    );
    const existingDns = (dnsList.result || []).find((r) => r.name === t.hostname);
    if (existingDns) {
      if (
        existingDns.type === "CNAME" &&
        existingDns.content === t.cnameTarget &&
        existingDns.proxied === true
      ) {
        console.log(
          `DNS CNAME already exists & matches: ${t.hostname} -> ${existingDns.content} (proxied=true, id=${existingDns.id})`
        );
        state.ssh_dns_records[t.hostname] = {
          zone_id: TIANSHOME_NET_ZONE_ID,
          record_id: existingDns.id,
          type: existingDns.type,
          content: existingDns.content,
          proxied: existingDns.proxied,
          created_by_us: Boolean(state.ssh_dns_records[t.hostname]?.created_by_us),
        };
      } else {
        throw new Error(
          `Refusing to overwrite existing DNS record for ${t.hostname}: ${existingDns.type} -> ${existingDns.content} (proxied=${existingDns.proxied})`
        );
      }
    } else {
      const createdDns = await cfApi(
        `/zones/${TIANSHOME_NET_ZONE_ID}/dns_records`,
        {
          method: "POST",
          body: {
            type: "CNAME",
            name: t.hostname,
            content: t.cnameTarget,
            proxied: true,
            ttl: 1,
            comment: "j7n-ssh-ca NATed router SSH tunnel (Track 2)",
          },
        }
      );
      const rec = createdDns.result;
      console.log(
        `Created DNS CNAME: ${rec.name} -> ${rec.content} (proxied=${rec.proxied}, id=${rec.id})`
      );
      state.ssh_dns_records[t.hostname] = {
        zone_id: TIANSHOME_NET_ZONE_ID,
        record_id: rec.id,
        type: rec.type,
        content: rec.content,
        proxied: rec.proxied,
        created_by_us: true,
      };
    }

    writeState(state);
  }

  console.log("Track 2 Phase A complete.");
}

main().catch((err) => {
  console.error(`Track 2 Phase A failed (status=${err.status || "n/a"}): ${err.message}`);
  process.exit(1);
});
