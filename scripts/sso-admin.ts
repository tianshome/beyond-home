#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = process.env.SSO_REPO_ROOT?.trim()
  ? resolve(process.env.SSO_REPO_ROOT.trim())
  : fileURLToPath(new URL("..", import.meta.url));

function resolveDefaultBaseUrl(): string {
  if (process.env.SSO_BASE_URL?.trim()) {
    return process.env.SSO_BASE_URL.trim().replace(/\/+$/, "");
  }
  const localConfigPath = resolve(REPO_ROOT, "infra/local.config.json");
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

function resolveDefaultTokenPath(): string {
  if (process.env.SSO_ADMIN_TOKEN_FILE?.trim()) {
    return resolve(process.cwd(), process.env.SSO_ADMIN_TOKEN_FILE.trim());
  }
  const cwdPath = resolve(process.cwd(), ".secrets/admin-api-token.txt");
  if (existsSync(cwdPath)) {
    return cwdPath;
  }
  return resolve(REPO_ROOT, ".secrets/admin-api-token.txt");
}

const DEFAULT_TOKEN_PATH = resolveDefaultTokenPath();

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
  console.log(`Usage: ./scripts/sso-admin <command> [flags]

Commands:
  users list
  users create --email <email> --username <user> --name <displayName> [--groups a,b]
  users set-groups --id <userId> --groups a,b
  groups list
  groups create --name <name> [--description <text>]
  invites create (--email <email> | --user-id <id>) [--ttl-hours 72] --out <file>
  password-resets create (--email <email> | --user-id <id>) [--ttl-minutes 60] --out <file>
  password-resets list [--user-id <id>]
  password-resets revoke --id <resetId>
  clients list
  clients upsert --client-id <id> --name <name> --redirect-uri <uri>[,<uri2>] --secret-file <jsonOrTxt> [--no-pkce]
  ssh ca-pub
  ssh list [--user-id <id>] [--active-only]
  ssh revoke --serial <n> [--reason <text>]
  ssh mint --email <email> --pubkey-file <path> [--principals a,b] [--ttl 300] --out <cert-path>
  ssh-service create --name <name> --email <ownerEmail> --principals <p1,p2> [--auth-type private_key_jwt|bearer_token] [--max-ttl 900] [--caller-cidrs <c1,c2>] [--source-address <cidrs>] [--allow-pty] [--allow-port-forwarding] [--allow-agent-forwarding] [--allow-user-rc] --out <0600-config-json>
  ssh-service list [--owner-user-id <id>]
  ssh-service revoke (--id <id> | --name <name>)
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

  const isPasswordResetGroup = group === "password-resets" || group === "password-reset";
  if (isPasswordResetGroup && action === "create") {
    const email = flags.email;
    const userId = flags["user-id"];
    const outPath = flags.out;
    if (!email && !userId) {
      throw new Error("--email or --user-id is required");
    }
    if (!outPath) {
      throw new Error("--out <file> is required to avoid printing password reset URLs to stdout");
    }
    let ttlMinutes = 60;
    if (flags["ttl-minutes"] !== undefined) {
      ttlMinutes = Number(flags["ttl-minutes"]);
      if (!Number.isFinite(ttlMinutes) || ttlMinutes <= 0) {
        throw new Error("--ttl-minutes must be a positive number");
      }
    }
    const payload: Record<string, unknown> = { ttlMinutes };
    if (userId) payload.userId = userId;
    if (email) payload.email = email;
    const data = await apiRequest("POST", "/api/admin/password-resets", payload);
    const resetUrl = typeof data.resetUrl === "string" ? data.resetUrl : "";
    if (!resetUrl) throw new Error("Server did not return resetUrl");
    const resolvedOut = resolve(outPath);
    writeFileSync(resolvedOut, `${resetUrl}\n`, { mode: 0o600 });
    chmodSync(resolvedOut, 0o600);
    console.log(
      JSON.stringify(
        {
          resetId: data.resetId,
          userId: data.userId,
          email: data.email,
          ttlMinutes: data.ttlMinutes,
          expiresAt: data.expiresAt,
          writtenTo: resolvedOut,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (isPasswordResetGroup && action === "list") {
    const qs = flags["user-id"] ? `?userId=${encodeURIComponent(flags["user-id"])}` : "";
    const data = await apiRequest("GET", `/api/admin/password-resets${qs}`);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (isPasswordResetGroup && action === "revoke") {
    if (!flags.id) throw new Error("--id <resetId> is required");
    const data = await apiRequest("POST", "/api/admin/password-resets/revoke", { resetId: flags.id });
    console.log(JSON.stringify(data, null, 2));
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

  if (group === "ssh-service" && action === "list") {
    const qs = flags["owner-user-id"]
      ? `?ownerUserId=${encodeURIComponent(flags["owner-user-id"])}`
      : "";
    const data = await apiRequest("GET", `/api/admin/ssh/service-principals${qs}`);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "ssh-service" && action === "revoke") {
    if (!flags.id && !flags.name) {
      throw new Error("--id or --name is required");
    }
    const payload: Record<string, unknown> = {};
    if (flags.id) payload.id = flags.id;
    if (flags.name) payload.name = flags.name;
    const data = await apiRequest("POST", "/api/admin/ssh/service-principals/revoke", payload);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (group === "ssh-service" && action === "create") {
    const name = flags.name;
    const email = flags.email;
    const userId = flags["user-id"];
    const principalsRaw = flags.principals;
    const outPath = flags.out;
    if (!name || (!email && !userId) || !principalsRaw || !outPath) {
      throw new Error(
        "--name, (--email or --user-id), --principals, and --out are required",
      );
    }
    const authType = flags["auth-type"] ?? "private_key_jwt";
    if (authType !== "private_key_jwt" && authType !== "bearer_token") {
      throw new Error("--auth-type must be private_key_jwt or bearer_token");
    }
    const allowedPrincipals = principalsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (allowedPrincipals.length === 0) {
      throw new Error("--principals must contain at least one principal");
    }
    const maxTtlSeconds = flags["max-ttl"] ? Number(flags["max-ttl"]) : 900;
    const allowedCallerCidrs = flags["caller-cidrs"]
      ? flags["caller-cidrs"].split(",").map((s) => s.trim()).filter(Boolean)
      : [];

    const payload: Record<string, unknown> = {
      name,
      authType,
      allowedPrincipals,
      maxTtlSeconds,
      allowedCallerCidrs,
      allowPty: flags["allow-pty"] === "true",
      allowPortForwarding: flags["allow-port-forwarding"] === "true",
      allowAgentForwarding: flags["allow-agent-forwarding"] === "true",
      allowUserRc: flags["allow-user-rc"] === "true",
    };
    if (email) payload.email = email;
    if (userId) payload.userId = userId;
    if (flags["source-address"]) payload.certSourceAddress = flags["source-address"];

    let privateJwk: (JsonWebKey & { kid?: string }) | undefined;
    if (authType === "private_key_jwt") {
      const kp = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      const exportedPriv = await crypto.subtle.exportKey("jwk", kp.privateKey);
      const exportedPub = await crypto.subtle.exportKey("jwk", kp.publicKey);
      const kid = `${name}-${Math.floor(Date.now() / 1000)}`;
      privateJwk = { ...exportedPriv, kid, alg: "ES256", use: "sig" };
      payload.publicJwk = {
        kty: exportedPub.kty,
        crv: exportedPub.crv,
        x: exportedPub.x,
        y: exportedPub.y,
        kid,
        alg: "ES256",
        use: "sig",
      };
    }

    const data = await apiRequest("POST", "/api/admin/ssh/service-principals", payload);
    const sp = (data.servicePrincipal ?? {}) as Record<string, unknown>;
    const servicePrincipalId = typeof sp.id === "string" ? sp.id : "";
    if (!servicePrincipalId) {
      throw new Error("Server did not return servicePrincipal.id");
    }

    const resolvedOut = resolve(outPath);
    const outDir = dirname(resolvedOut);
    if (!existsSync(outDir)) {
      mkdirSync(outDir, { recursive: true, mode: 0o700 });
    }
    const configPayload: Record<string, unknown> = {
      servicePrincipalId,
      name,
      idpBaseUrl: DEFAULT_BASE_URL.replace(/\/+$/g, ""),
      authType,
      defaultPrincipals: allowedPrincipals,
      defaultTtlSeconds: Math.min(600, maxTtlSeconds),
    };
    if (privateJwk) {
      configPayload.privateJwk = privateJwk;
    } else if (typeof data.bearerToken === "string") {
      configPayload.bearerToken = data.bearerToken;
    } else {
      throw new Error("Server did not return bearerToken for bearer_token service principal");
    }

    writeFileSync(resolvedOut, `${JSON.stringify(configPayload, null, 2)}\n`, { mode: 0o600 });
    chmodSync(resolvedOut, 0o600);
    console.log(
      JSON.stringify(
        {
          id: servicePrincipalId,
          name,
          authType,
          ownerEmail: sp.ownerEmail,
          allowedPrincipals: sp.allowedPrincipals,
          maxTtlSeconds: sp.maxTtlSeconds,
          allowedCallerCidrs: sp.allowedCallerCidrs,
          certSourceAddress: sp.certSourceAddress,
          writtenTo: resolvedOut,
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
