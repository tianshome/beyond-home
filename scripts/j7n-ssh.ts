#!/usr/bin/env node
/**
 * j7n-ssh — Zero-dependency Node 24 CLI for auth.example.org Ed25519 SSH User CA.
 *
 * Commands:
 *   j7n-ssh login [--ttl 3600] [--key ~/.ssh/j7n_ephemeral_ed25519] [--principals a,b] [--no-agent] [--url https://auth.example.org]
 *   j7n-ssh status [--key ~/.ssh/j7n_ephemeral_ed25519]
 *   j7n-ssh logout [--key ~/.ssh/j7n_ephemeral_ed25519]
 *   j7n-ssh ca-pub [--url https://auth.example.org]
 */

import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, resolve } from "node:path";

function resolveDefaultBaseUrl(): string {
  if (process.env.SSO_BASE_URL?.trim()) {
    return process.env.SSO_BASE_URL.trim().replace(/\/+$/, "");
  }
  const localConfigPath = new URL("../infra/local.config.json", import.meta.url);
  if (existsSync(localConfigPath)) {
    try {
      const parsed = JSON.parse(readFileSync(localConfigPath, "utf8")) as {
        idpBaseUrl?: unknown;
      };
      if (typeof parsed.idpBaseUrl === "string" && parsed.idpBaseUrl.trim().length > 0) {
        return parsed.idpBaseUrl.trim().replace(/\/+$/, "");
      }
    } catch {
      // Fall through to default placeholder URL.
    }
  }
  return "https://auth.example.org";
}

const DEFAULT_BASE_URL = resolveDefaultBaseUrl();
const DEFAULT_CLIENT_ID = process.env.J7N_SSH_CLIENT_ID ?? "j7n-ssh-cli";
const DEFAULT_KEY_PATH = "~/.ssh/j7n_ephemeral_ed25519";
const DEFAULT_TTL_SECONDS = 3600;
const DEVICE_SCOPE = "openid email profile groups ssh:sign";
const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

interface ParsedArgs {
  command: string | undefined;
  flags: Record<string, string>;
}

interface DeviceAuthResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete?: string;
  expires_in?: number;
  interval?: number;
}

interface TokenResponse {
  access_token?: string;
  token_type?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

interface SignResponse {
  certificate?: string;
  serial?: number | string;
  principals?: string[];
  validAfter?: string | number;
  validBefore?: string | number;
  valid_after?: string | number;
  valid_before?: string | number;
  error?: string;
}

function parseArgs(argv: string[]): ParsedArgs {
  let command: string | undefined;
  const flags: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = "true";
        }
      }
    } else if (!command) {
      command = arg;
    } else {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
  }
  return { command, flags };
}

function expandHome(inputPath: string): string {
  if (inputPath === "~") return homedir();
  if (inputPath.startsWith("~/")) return resolve(homedir(), inputPath.slice(2));
  return resolve(inputPath);
}

function normalizeBaseUrl(raw: string): string {
  const url = new URL(raw);
  if (url.username || url.password) {
    throw new Error("Base URL must not contain embedded credentials.");
  }
  if (url.protocol === "https:") {
    return raw.replace(/\/+$/g, "");
  }
  if (url.protocol === "http:") {
    const host = url.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1") {
      return raw.replace(/\/+$/g, "");
    }
    throw new Error(`Refusing insecure http:// URL for non-loopback host: ${host}`);
  }
  throw new Error(`Unsupported URL protocol: ${url.protocol}`);
}

function certPathFor(keyPath: string): string {
  return `${keyPath}-cert.pub`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, ms);
  });
}

function ensureEphemeralKeypair(keyPath: string): string {
  const pubPath = `${keyPath}.pub`;
  const parent = dirname(keyPath);
  if (!existsSync(parent)) {
    mkdirSync(parent, { recursive: true, mode: 0o700 });
  }

  if (!existsSync(keyPath)) {
    if (existsSync(pubPath)) {
      throw new Error(
        `Public key ${pubPath} exists without private key ${keyPath}; refusing to overwrite.`,
      );
    }
    console.log(`Generating ephemeral Ed25519 keypair at ${keyPath}...`);
    execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "", "-f", keyPath], {
      stdio: ["ignore", "ignore", "inherit"],
    });
  } else if (!existsSync(pubPath)) {
    const derived = execFileSync("ssh-keygen", ["-y", "-f", keyPath], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
    }).trim();
    if (!derived.startsWith("ssh-ed25519 ")) {
      throw new Error(`Existing key ${keyPath} is not a valid Ed25519 private key.`);
    }
    writeFileSync(pubPath, `${derived}\n`, { mode: 0o644 });
  }

  chmodSync(keyPath, 0o600);
  const pubKey = readFileSync(pubPath, "utf8").trim();
  if (!pubKey.startsWith("ssh-ed25519 ")) {
    throw new Error(`Key at ${pubPath} must be an ssh-ed25519 public key.`);
  }
  return pubKey;
}

function writeCertAtomic(certPath: string, certificate: string): void {
  const trimmed = certificate.trim();
  if (!trimmed.startsWith("ssh-ed25519-cert-v01@openssh.com ")) {
    throw new Error("Server returned an unexpected certificate format.");
  }
  const tmpPath = `${certPath}.tmp.${process.pid}`;
  writeFileSync(tmpPath, `${trimmed}\n`, { mode: 0o644 });
  chmodSync(tmpPath, 0o644);
  renameSync(tmpPath, certPath);
}

function inspectCert(certPath: string): string {
  return execFileSync("ssh-keygen", ["-L", "-f", certPath], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function extractCertField(output: string, label: string): string | undefined {
  const re = new RegExp(`^\\s*${label}:\\s*(.+)$`, "m");
  return re.exec(output)?.[1]?.trim();
}

function extractPrincipals(output: string): string[] {
  const lines = output.split(/\r?\n/);
  const result: string[] = [];
  let inPrincipals = false;
  for (const line of lines) {
    if (/^\s*Principals:\s*$/.test(line)) {
      inPrincipals = true;
      continue;
    }
    if (inPrincipals) {
      if (/^\s{16,}\S/.test(line)) {
        result.push(line.trim());
      } else {
        break;
      }
    }
  }
  return result;
}

function parseCertValidUntil(output: string): Date | undefined {
  const validLine = extractCertField(output, "Valid");
  if (!validLine) return undefined;
  const match = /\bto\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})/.exec(validLine);
  if (!match?.[1]) return undefined;
  // ssh-keygen prints local timestamps without offset; let Date parse it in local tz.
  const parsed = new Date(match[1]);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

function parseJsonSafe<T>(text: string): T | null {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

async function cmdLogin(flags: Record<string, string>): Promise<void> {
  const baseUrl = normalizeBaseUrl(flags.url ?? DEFAULT_BASE_URL);
  const clientId = flags["client-id"] ?? DEFAULT_CLIENT_ID;
  const keyPath = expandHome(flags.key ?? DEFAULT_KEY_PATH);
  const certPath = certPathFor(keyPath);
  const noAgent = flags["no-agent"] === "true";

  const ttlRaw = flags.ttl ?? String(DEFAULT_TTL_SECONDS);
  const ttlSeconds = Number.parseInt(ttlRaw, 10);
  if (!Number.isFinite(ttlSeconds) || String(ttlSeconds) !== ttlRaw.trim() || ttlSeconds <= 0) {
    throw new Error(`Invalid --ttl value: ${ttlRaw} (must be a positive integer in seconds)`);
  }

  let principals: string[] | undefined;
  if (flags.principals !== undefined) {
    const parsed = flags.principals
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (parsed.length === 0) {
      throw new Error("--principals must contain at least one non-empty principal.");
    }
    principals = parsed;
  }

  const publicKey = ensureEphemeralKeypair(keyPath);

  const authBody = new URLSearchParams({
    client_id: clientId,
    scope: DEVICE_SCOPE,
  });

  const authRes = await fetch(`${baseUrl}/oauth2/device_authorization`, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: authBody.toString(),
  });
  const authText = await authRes.text();
  const authJson = parseJsonSafe<DeviceAuthResponse & { error?: string; error_description?: string }>(
    authText,
  );
  if (!authRes.ok || !authJson?.device_code || !authJson.user_code || !authJson.verification_uri) {
    const detail = authJson?.error_description ?? authJson?.error ?? `HTTP ${authRes.status}`;
    throw new Error(`Device authorization failed: ${detail}`);
  }

  const verifyUrl = authJson.verification_uri_complete ?? authJson.verification_uri;
  const expiresIn = typeof authJson.expires_in === "number" && authJson.expires_in > 0 ? authJson.expires_in : 300;
  let intervalSec = typeof authJson.interval === "number" && authJson.interval > 0 ? authJson.interval : 5;
  const deadlineMs = Date.now() + expiresIn * 1000;

  console.log("");
  console.log("Authorize this SSH certificate request in your browser:");
  console.log(`  URL:       ${verifyUrl}`);
  console.log(`  User code: ${authJson.user_code}`);
  if (!authJson.verification_uri_complete) {
    console.log(`  (Open ${authJson.verification_uri} and enter the code above.)`);
  }
  console.log(`  Expires in ${expiresIn}s. Waiting for approval...`);
  console.log("");

  let accessToken: string | undefined;
  while (Date.now() < deadlineMs) {
    await sleep(intervalSec * 1000);
    if (Date.now() >= deadlineMs) break;

    const pollBody = new URLSearchParams({
      grant_type: DEVICE_GRANT_TYPE,
      device_code: authJson.device_code,
      client_id: clientId,
    });

    const tokenRes = await fetch(`${baseUrl}/oauth2/token`, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: pollBody.toString(),
    });
    const tokenText = await tokenRes.text();
    const tokenJson = parseJsonSafe<TokenResponse>(tokenText);

    if (tokenRes.ok && tokenJson?.access_token) {
      accessToken = tokenJson.access_token;
      break;
    }

    const err = tokenJson?.error;
    if (err === "authorization_pending") {
      continue;
    }
    if (err === "slow_down") {
      intervalSec += 5;
      continue;
    }
    if (err === "access_denied") {
      throw new Error("Authorization denied by user.");
    }
    if (err === "expired_token") {
      throw new Error("Device authorization code expired. Run `j7n-ssh login` again.");
    }
    const desc = tokenJson?.error_description ?? err ?? `HTTP ${tokenRes.status}`;
    throw new Error(`Token polling failed: ${desc}`);
  }

  if (!accessToken) {
    throw new Error("Timed out waiting for browser authorization.");
  }

  const signPayload: Record<string, unknown> = {
    publicKey,
    ttlSeconds,
  };
  if (principals) {
    signPayload.principals = principals;
  }

  const signRes = await fetch(`${baseUrl}/api/ssh/sign`, {
    method: "POST",
    redirect: "error",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(signPayload),
  });
  const signText = await signRes.text();
  const signJson = parseJsonSafe<SignResponse>(signText);
  if (!signRes.ok || !signJson?.certificate) {
    const detail = signJson?.error ?? `HTTP ${signRes.status}`;
    throw new Error(`Certificate signing failed: ${detail}`);
  }

  writeCertAtomic(certPath, signJson.certificate);

  const inspected = inspectCert(certPath);
  const serial = extractCertField(inspected, "Serial") ?? String(signJson.serial ?? "unknown");
  const valid = extractCertField(inspected, "Valid") ?? "unknown";
  const certPrincipals = extractPrincipals(inspected);

  console.log("SSH user certificate issued:");
  console.log(`  Key:        ${keyPath}`);
  console.log(`  Cert:       ${certPath}`);
  console.log(`  Serial:     ${serial}`);
  console.log(`  Principals: ${certPrincipals.length > 0 ? certPrincipals.join(", ") : "(none)"}`);
  console.log(`  Valid:      ${valid}`);

  if (noAgent) {
    console.log("  Agent:      skipped (--no-agent)");
  } else if (!process.env.SSH_AUTH_SOCK) {
    console.log("  Agent:      skipped (SSH_AUTH_SOCK is not set)");
  } else {
    try {
      execFileSync("ssh-add", [keyPath], { stdio: ["ignore", "pipe", "pipe"] });
      console.log("  Agent:      loaded into ssh-agent");
    } catch {
      console.warn(
        `  Agent:      warning — could not add ${keyPath} to ssh-agent; pass -i ${keyPath} explicitly.`,
      );
    }
  }
}

function cmdStatus(flags: Record<string, string>): void {
  const keyPath = expandHome(flags.key ?? DEFAULT_KEY_PATH);
  const certPath = certPathFor(keyPath);
  if (!existsSync(certPath)) {
    console.error(`No certificate found at ${certPath}`);
    process.exitCode = 1;
    return;
  }
  const output = inspectCert(certPath);
  process.stdout.write(output);
  const validUntil = parseCertValidUntil(output);
  if (validUntil && validUntil.getTime() <= Date.now()) {
    console.error("\nStatus: EXPIRED");
    process.exitCode = 1;
  } else if (validUntil) {
    const remainingSec = Math.floor((validUntil.getTime() - Date.now()) / 1000);
    console.log(`\nStatus: VALID (${remainingSec}s remaining)`);
  }
}

function cmdLogout(flags: Record<string, string>): void {
  const keyPath = expandHome(flags.key ?? DEFAULT_KEY_PATH);
  const certPath = certPathFor(keyPath);

  if (process.env.SSH_AUTH_SOCK && existsSync(keyPath)) {
    try {
      execFileSync("ssh-add", ["-d", keyPath], { stdio: ["ignore", "ignore", "ignore"] });
      console.log(`Removed ${keyPath} from ssh-agent.`);
    } catch {
      // Key was not loaded in agent (or agent rejected removal); continue cleanup.
    }
  }

  if (existsSync(certPath)) {
    unlinkSync(certPath);
    console.log(`Deleted certificate ${certPath}.`);
  } else {
    console.log(`No certificate to delete at ${certPath}.`);
  }
  console.log("Static SSH keys and private key files were left untouched.");
}

async function cmdCaPub(flags: Record<string, string>): Promise<void> {
  const baseUrl = normalizeBaseUrl(flags.url ?? DEFAULT_BASE_URL);
  const res = await fetch(`${baseUrl}/api/ssh/ca.pub`, { redirect: "error" });
  if (!res.ok) {
    throw new Error(`Failed to fetch CA public key: HTTP ${res.status}`);
  }
  const text = (await res.text()).trim();
  if (!text.startsWith("ssh-ed25519 ")) {
    throw new Error("Server returned an unexpected CA public key format.");
  }
  console.log(text);
}

function usage(): void {
  console.log(`Usage: j7n-ssh <command> [options]

Commands:
  login    Authorize via browser (RFC 8628) and mint a short-lived SSH user cert
           Options:
             --ttl <seconds>         Certificate lifetime (default: ${DEFAULT_TTL_SECONDS})
             --key <path>            Ephemeral Ed25519 key path (default: ${DEFAULT_KEY_PATH})
             --principals <a,b>      Requested SSH principals (comma-separated)
             --no-agent              Do not run ssh-add after signing
             --url <base-url>        IdP base URL (default: ${DEFAULT_BASE_URL})
             --client-id <id>        OAuth client_id (default: ${DEFAULT_CLIENT_ID})
  status   Inspect the current certificate with ssh-keygen -L
           Options: --key <path>
  logout   Unload ephemeral key from ssh-agent and remove <key>-cert.pub
           Options: --key <path>
  ca-pub   Fetch and print the SSH User CA public key
           Options: --url <base-url>
`);
}

async function main(): Promise<void> {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (!command || command === "help" || flags.help === "true") {
    usage();
    return;
  }

  switch (command) {
    case "login":
      await cmdLogin(flags);
      break;
    case "status":
      cmdStatus(flags);
      break;
    case "logout":
      cmdLogout(flags);
      break;
    case "ca-pub":
      await cmdCaPub(flags);
      break;
    default:
      throw new Error(`Unknown command: ${command}`);
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`j7n-ssh: ${message}`);
  process.exit(1);
});
