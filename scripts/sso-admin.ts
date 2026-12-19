#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { resolve } from "node:path";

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
const DEFAULT_TOKEN_PATH = resolve(
  process.cwd(),
  process.env.SSO_ADMIN_TOKEN_FILE ?? ".secrets/admin-api-token.txt",
);

function parseArgs(argv: string[]): { command: string[]; flags: Record<string, string> } {
  const command: string[] = [];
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
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = "true";
        }
      }
    } else {
      command.push(arg);
    }
  }
  return { command, flags };
}

function readAdminToken(): string {
  const token = readFileSync(DEFAULT_TOKEN_PATH, "utf8").trim();
  if (!token) {
    throw new Error(`Admin token file is empty: ${DEFAULT_TOKEN_PATH}`);
  }
  return token;
}

async function apiRequest(
  method: string,
  path: string,
  body?: unknown,
): Promise<Record<string, unknown>> {
  const token = readAdminToken();
  const baseUrl = DEFAULT_BASE_URL.replace(/\/+$/g, "");
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error(`HTTP ${res.status} from ${path}: non-JSON response`);
  }
  if (!res.ok) {
    const msg = typeof json.error === "string" ? json.error : `HTTP ${res.status}`;
    throw new Error(`Admin API error (${res.status}): ${msg}`);
  }
  return json;
}

function usage(): void {
  console.log(`Usage: node scripts/sso-admin.ts <command> [flags]

Commands:
  users list
  users create --email <email> --username <user> --name <displayName> [--groups a,b]
  users set-groups --id <userId> --groups a,b
  groups list
  groups create --name <name> [--description <text>]
  invites create (--email <email> | --user-id <id>) [--ttl-hours 72] --out <file>
  clients list
  clients upsert --client-id <id> --name <name> --redirect-uri <uri>[,<uri2>] --secret-file <jsonOrTxt> [--no-pkce]
  ssh ca-pub
  ssh list [--user-id <id>] [--active-only]
  ssh revoke --serial <n> [--reason <text>]
  ssh mint --email <email> --pubkey-file <path> [--principals a,b] [--ttl 300] --out <cert-path>
  otc create (--email <email> | --user-id <id>) [--label <text>] [--code-ttl 300] [--session-ttl 3600] --out <file>
  otc list [--user-id <id>]
  otc revoke --id <otcId>
`);
}

async function main(): Promise<void> {
  const { command, flags } = parseArgs(process.argv.slice(2));
  const [group, action] = command;

  if (!group || group === "help" || flags.help === "true") {
    usage();
    return;
  }

  if (group === "users" && action === "list") {
    const data = await apiRequest("GET", "/api/admin/users");
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "users" && action === "create") {
    const email = flags.email;
    const username = flags.username;
    const displayName = flags.name;
    if (!email || !username || !displayName) {
      throw new Error("--email, --username, and --name are required");
    }
    const groups = flags.groups
      ? flags.groups.split(",").map((s) => s.trim()).filter(Boolean)
      : [];
    const data = await apiRequest("POST", "/api/admin/users", {
      email,
      username,
      displayName,
      groups,
    });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "users" && action === "set-groups") {
    if (!flags.id || flags.groups === undefined) {
      throw new Error("--id and --groups are required");
    }
    const groups = flags.groups.split(",").map((s) => s.trim()).filter(Boolean);
    const data = await apiRequest("POST", `/api/admin/users/${encodeURIComponent(flags.id)}/groups`, {
      groups,
    });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "groups" && action === "list") {
    const data = await apiRequest("GET", "/api/admin/groups");
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "groups" && action === "create") {
    if (!flags.name) throw new Error("--name is required");
    const data = await apiRequest("POST", "/api/admin/groups", {
      name: flags.name,
      description: flags.description ?? "",
    });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "invites" && action === "create") {
    const payload: Record<string, unknown> = {
      ttlHours: flags["ttl-hours"] ? Number(flags["ttl-hours"]) : 72,
    };
    if (flags["user-id"]) payload.userId = flags["user-id"];
    if (flags.email) payload.email = flags.email;
    const data = await apiRequest("POST", "/api/admin/invites", payload);
    const enrollUrl = typeof data.enrollUrl === "string" ? data.enrollUrl : "";
    if (!enrollUrl) throw new Error("Server did not return enrollUrl");
    if (!flags.out) {
      throw new Error("--out <file> is required to avoid printing enrollment tokens to stdout");
    }
    writeFileSync(resolve(flags.out), `${enrollUrl}\n`, { mode: 0o600 });
    chmodSync(resolve(flags.out), 0o600);
    console.log(
      JSON.stringify(
        {
          inviteId: data.inviteId,
          userId: data.userId,
          email: data.email,
          expiresAt: data.expiresAt,
          writtenTo: resolve(flags.out),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (group === "clients" && action === "list") {
    const data = await apiRequest("GET", "/api/admin/clients");
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "clients" && action === "upsert") {
    const clientId = flags["client-id"];
    const name = flags.name;
    const redirectUriFlag = flags["redirect-uri"];
    const secretFile = flags["secret-file"];
    if (!clientId || !name || !redirectUriFlag || !secretFile) {
      throw new Error("--client-id, --name, --redirect-uri, and --secret-file are required");
    }
    const rawSecretFile = readFileSync(resolve(secretFile), "utf8").trim();
    let clientSecret = rawSecretFile;
    if (rawSecretFile.startsWith("{")) {
      const parsed = JSON.parse(rawSecretFile) as { client_secret?: string };
      if (!parsed.client_secret) {
        throw new Error("JSON secret file missing client_secret field");
      }
      clientSecret = parsed.client_secret;
    }
    const redirectUris = redirectUriFlag.split(",").map((s) => s.trim()).filter(Boolean);
    const data = await apiRequest("POST", "/api/admin/clients", {
      clientId,
      name,
      redirectUris,
      clientSecret,
      requirePkce: flags["no-pkce"] !== "true",
    });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "ssh" && action === "ca-pub") {
    const baseUrl = DEFAULT_BASE_URL.replace(/\/+$/g, "");
    const res = await fetch(`${baseUrl}/api/ssh/ca.pub`);
    if (!res.ok) {
      throw new Error(`Failed to fetch CA public key: HTTP ${res.status}`);
    }
    process.stdout.write(await res.text());
    return;
  }

  if (group === "ssh" && action === "list") {
    const params = new URLSearchParams();
    if (flags["user-id"]) params.set("userId", flags["user-id"]);
    if (flags["active-only"] === "true") params.set("activeOnly", "true");
    const qs = params.toString();
    const data = await apiRequest("GET", `/api/admin/ssh/certs${qs ? `?${qs}` : ""}`);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "ssh" && action === "revoke") {
    const serial = Number(flags.serial);
    if (!Number.isInteger(serial) || serial <= 0) {
      throw new Error("--serial <positive integer> is required");
    }
    const data = await apiRequest("POST", "/api/admin/ssh/revoke", {
      serial,
      reason: flags.reason ?? "revoked_by_admin_cli",
    });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "ssh" && action === "mint") {
    const email = flags.email;
    const userId = flags["user-id"];
    const pubkeyFile = flags["pubkey-file"];
    const outPath = flags.out;
    if ((!email && !userId) || !pubkeyFile || !outPath) {
      throw new Error("(--email or --user-id), --pubkey-file, and --out are required");
    }
    const publicKey = readFileSync(resolve(pubkeyFile), "utf8").trim();
    const principals = flags.principals
      ? flags.principals.split(",").map((s) => s.trim()).filter(Boolean)
      : undefined;
    const ttlSeconds = flags.ttl ? Number(flags.ttl) : 300;
    const payload: Record<string, unknown> = { publicKey, ttlSeconds };
    if (email) payload.email = email;
    if (userId) payload.userId = userId;
    if (principals && principals.length > 0) payload.principals = principals;
    const data = await apiRequest("POST", "/api/admin/ssh/mint", payload);
    const certificate = typeof data.certificate === "string" ? data.certificate : "";
    if (!certificate) throw new Error("Server returned no certificate");
    writeFileSync(resolve(outPath), certificate, { mode: 0o644 });
    chmodSync(resolve(outPath), 0o644);
    console.log(
      JSON.stringify(
        {
          serial: data.serial,
          keyId: data.keyId,
          principals: data.principals,
          fingerprint: data.fingerprint,
          validAfter: data.validAfter,
          validBefore: data.validBefore,
          expiresAt: data.expiresAt,
          writtenTo: resolve(outPath),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (group === "otc" && action === "create") {
    const email = flags.email;
    const userId = flags["user-id"];
    const outPath = flags.out;
    if (!email && !userId) {
      throw new Error("--email or --user-id is required");
    }
    if (!outPath) {
      throw new Error("--out <file> is required to avoid printing one-time codes to stdout");
    }
    const payload: Record<string, unknown> = {
      codeTtlSeconds: flags["code-ttl"] ? Number(flags["code-ttl"]) : 300,
      sessionTtlSeconds: flags["session-ttl"] ? Number(flags["session-ttl"]) : 3600,
    };
    if (email) payload.email = email;
    if (userId) payload.userId = userId;
    if (flags.label) payload.label = flags.label;
    const data = await apiRequest("POST", "/api/admin/otc", payload);
    const code = typeof data.code === "string" ? data.code : "";
    const quickLoginUrl = typeof data.quickLoginUrl === "string" ? data.quickLoginUrl : "";
    if (!code) throw new Error("Server did not return one-time code");
    writeFileSync(resolve(outPath), `CODE=${code}\nURL=${quickLoginUrl}\n`, { mode: 0o600 });
    chmodSync(resolve(outPath), 0o600);
    console.log(
      JSON.stringify(
        {
          otcId: data.otcId,
          userId: data.userId,
          email: data.email,
          codePrefix: data.codePrefix,
          label: data.label,
          codeTtlSeconds: data.codeTtlSeconds,
          sessionTtlSeconds: data.sessionTtlSeconds,
          expiresAt: data.expiresAt,
          writtenTo: resolve(outPath),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (group === "otc" && action === "list") {
    const qs = flags["user-id"] ? `?userId=${encodeURIComponent(flags["user-id"])}` : "";
    const data = await apiRequest("GET", `/api/admin/otc${qs}`);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "otc" && action === "revoke") {
    if (!flags.id) throw new Error("--id <otcId> is required");
    const data = await apiRequest("POST", "/api/admin/otc/revoke", { otcId: flags.id });
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  usage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
