import fs from "node:fs";
import path from "node:path";

export const REPO_ROOT = path.resolve(import.meta.dirname, "..");
export const INFRA_DIR = path.join(REPO_ROOT, "infra");
export const SECRETS_DIR = path.join(REPO_ROOT, ".secrets");
export const STATE_PATH = path.join(INFRA_DIR, "state.json");
export const SNAPSHOT_PATH = path.join(INFRA_DIR, "pre-rollout-snapshot.json");

export const LOCAL_CONFIG_PATH = path.join(INFRA_DIR, "local.config.json");

function loadLocalConfig() {
  if (!fs.existsSync(LOCAL_CONFIG_PATH)) {
    throw new Error(
      `Missing ${LOCAL_CONFIG_PATH}. Copy infra/local.config.example.json to infra/local.config.json and fill in your Cloudflare IDs.`
    );
  }
  return JSON.parse(fs.readFileSync(LOCAL_CONFIG_PATH, "utf8"));
}

export const LOCAL_CONFIG = loadLocalConfig();
export const KNOWN_IDS = LOCAL_CONFIG.knownIds;

export function loadEnvLocal() {
  const envPath = path.join(REPO_ROOT, ".env.local");
  const raw = fs.readFileSync(envPath, "utf8");
  const env = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    env[key] = val;
  }
  const accountId = env.CLOUDFLARE_ACCOUNT_ID || KNOWN_IDS.accountId;
  const apiToken = env.CLOUDFLARE_API_TOKEN;
  if (!apiToken) {
    throw new Error("CLOUDFLARE_API_TOKEN missing in .env.local");
  }
  return { accountId, apiToken };
}

export async function cfApi(apiPath, options = {}) {
  const { apiToken } = loadEnvLocal();
  const url = apiPath.startsWith("https://")
    ? apiPath
    : `https://api.cloudflare.com/client/v4${apiPath}`;
  const headers = {
    Authorization: `Bearer ${apiToken}`,
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  const res = await fetch(url, {
    method: options.method || "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  if (!res.ok || (json && json.success === false)) {
    const errSummary = json?.errors
      ? JSON.stringify(json.errors)
      : `HTTP ${res.status}`;
    const err = new Error(
      `Cloudflare API ${options.method || "GET"} ${apiPath} failed (${res.status}): ${errSummary}`
    );
    err.status = res.status;
    err.errors = json?.errors || [];
    err.messages = json?.messages || [];
    throw err;
  }
  return json;
}

export async function cfApiPaginated(apiPath) {
  const items = [];
  let page = 1;
  while (true) {
    const sep = apiPath.includes("?") ? "&" : "?";
    const data = await cfApi(`${apiPath}${sep}per_page=100&page=${page}`);
    if (Array.isArray(data.result)) {
      items.push(...data.result);
    }
    const info = data.result_info;
    if (!info || !info.total_pages || page >= info.total_pages) {
      break;
    }
    page += 1;
  }
  return items;
}

const SENSITIVE_KEY_RE =
  /(secret|password|private_?key|token_value|authorization|client_secret|api_key|encryption_key|totp_secret|signing_key)/i;

export function redactSecrets(value) {
  if (Array.isArray(value)) {
    return value.map(redactSecrets);
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RE.test(k) && typeof v === "string") {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactSecrets(v);
      }
    }
    return out;
  }
  return value;
}

export function readState() {
  if (!fs.existsSync(STATE_PATH)) {
    return {
      account_id: KNOWN_IDS.accountId,
      auth_domain: KNOWN_IDS.authDomain,
      zones: { ...KNOWN_IDS.zones },
      created_at: new Date().toISOString(),
    };
  }
  return JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
}

export function writeState(state) {
  state.updated_at = new Date().toISOString();
  fs.mkdirSync(INFRA_DIR, { recursive: true });
  fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", {
    mode: 0o644,
  });
}

export function writeSecretFile(filename, content) {
  fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(SECRETS_DIR, 0o700);
  const fullPath = path.join(SECRETS_DIR, filename);
  fs.writeFileSync(fullPath, content, { mode: 0o600 });
  fs.chmodSync(fullPath, 0o600);
  return fullPath;
}
