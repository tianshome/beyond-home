import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  REPO_ROOT,
  SECRETS_DIR,
  cfApi,
  loadEnvLocal,
  readState,
  writeSecretFile,
} from "./lib.mjs";

const REQUIRED_EXISTING_SECRETS = [
  "OIDC_SIGNING_PRIVATE_JWK",
  "OIDC_SIGNING_PUBLIC_JWK",
  "SSO_ENCRYPTION_KEY",
  "ADMIN_API_TOKEN_HASH",
  "SSH_CA_ED25519_PKCS8_B64",
  "SSH_CA_ED25519_PUB_RAW_B64",
];

function ensureAgentSecret() {
  fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(SECRETS_DIR, 0o700);

  const tokenPath = path.join(SECRETS_DIR, "ssh-agent-token.txt");
  const workerSecretsPath = path.join(SECRETS_DIR, "worker-secrets.json");
  if (!fs.existsSync(workerSecretsPath)) {
    throw new Error("Missing .secrets/worker-secrets.json — refusing to overwrite");
  }

  let token;
  let action = "reused";
  if (fs.existsSync(tokenPath)) {
    token = fs.readFileSync(tokenPath, "utf8").trim();
    fs.chmodSync(tokenPath, 0o600);
    if (token.length < 32) {
      throw new Error("Existing .secrets/ssh-agent-token.txt is unexpectedly short");
    }
  } else {
    token = crypto.randomBytes(32).toString("base64url");
    writeSecretFile("ssh-agent-token.txt", `${token}\n`);
    action = "created";
  }

  const tokenHash = crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const workerSecrets = JSON.parse(fs.readFileSync(workerSecretsPath, "utf8"));
  for (const key of REQUIRED_EXISTING_SECRETS) {
    if (!workerSecrets[key]) {
      throw new Error(`Existing secret ${key} missing from worker-secrets.json!`);
    }
  }
  workerSecrets.SSH_AGENT_TOKEN_HASH = tokenHash;
  writeSecretFile("worker-secrets.json", JSON.stringify(workerSecrets, null, 2) + "\n");

  return {
    action,
    workerSecretKeys: Object.keys(workerSecrets).sort(),
  };
}

async function applyMigration0003() {
  const { accountId } = loadEnvLocal();
  const state = readState();
  const d1Id = state.d1_database_id;
  if (!d1Id) {
    throw new Error("Missing d1_database_id in infra/state.json");
  }
  const sqlPath = path.join(REPO_ROOT, "migrations", "0003_one_time_codes.sql");
  const sql = fs.readFileSync(sqlPath, "utf8");
  const res = await cfApi(`/accounts/${accountId}/d1/database/${d1Id}/query`, {
    method: "POST",
    body: { sql },
  });
  return { d1Id, success: Boolean(res?.success) };
}

async function main() {
  const secretInfo = ensureAgentSecret();
  console.log(`ssh-agent-token.txt: ${secretInfo.action} (mode 0600, value redacted)`);
  console.log(`worker-secrets.json keys (0600): [${secretInfo.workerSecretKeys.join(", ")}]`);

  const migInfo = await applyMigration0003();
  console.log(`Applied migrations/0003_one_time_codes.sql to D1 ${migInfo.d1Id} (success=${migInfo.success})`);
}

main().catch((err) => {
  console.error(`setup-ssh-agent-secret failed (status=${err.status || "n/a"}): ${err.message}`);
  process.exit(1);
});
