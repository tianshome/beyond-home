import { existsSync, readFileSync } from "node:fs";
import { bindings, defineConfig, exports } from "cf/config";

function resolveD1DatabaseId(): string | undefined {
  const fromEnv = process.env.SSO_D1_DATABASE_ID?.trim();
  if (fromEnv) return fromEnv;
  const statePath = new URL("./infra/state.json", import.meta.url);
  if (existsSync(statePath)) {
    try {
      const parsed = JSON.parse(readFileSync(statePath, "utf8")) as {
        d1_database_id?: unknown;
      };
      if (typeof parsed.d1_database_id === "string" && parsed.d1_database_id.length > 0) {
        return parsed.d1_database_id;
      }
    } catch {
      // Fall through if state.json is malformed during initial setup.
    }
  }
  return undefined;
}

function resolveIdpConfig(): {
  idpDomain: string;
  idpBaseUrl: string;
  accessTeamDomain: string;
} {
  let localDomain: string | undefined;
  let localBaseUrl: string | undefined;
  let localAccessTeamDomain: string | undefined;
  const localConfigPath = new URL("./infra/local.config.json", import.meta.url);
  if (existsSync(localConfigPath)) {
    try {
      const parsed = JSON.parse(readFileSync(localConfigPath, "utf8")) as {
        idpDomain?: unknown;
        idpBaseUrl?: unknown;
        knownIds?: { authDomain?: unknown };
      };
      if (typeof parsed.idpDomain === "string" && parsed.idpDomain.trim().length > 0) {
        localDomain = parsed.idpDomain.trim();
      }
      if (typeof parsed.idpBaseUrl === "string" && parsed.idpBaseUrl.trim().length > 0) {
        localBaseUrl = parsed.idpBaseUrl.trim().replace(/\/+$/, "");
      }
      if (
        typeof parsed.knownIds?.authDomain === "string" &&
        parsed.knownIds.authDomain.trim().length > 0
      ) {
        localAccessTeamDomain = parsed.knownIds.authDomain.trim();
      }
    } catch {
      // Fall through to defaults if local.config.json is malformed.
    }
  }
  const idpDomain = process.env.SSO_IDP_DOMAIN?.trim() || localDomain || "auth.example.org";
  const idpBaseUrl =
    process.env.SSO_ISSUER_URL?.trim().replace(/\/+$/, "") ||
    localBaseUrl ||
    `https://${idpDomain}`;
  const rawTeamDomain =
    process.env.SSO_ACCESS_TEAM_DOMAIN?.trim() || localAccessTeamDomain || "";
  const accessTeamDomain = rawTeamDomain
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "");
  return { idpDomain, idpBaseUrl, accessTeamDomain };
}

const d1DatabaseId = resolveD1DatabaseId();
const { idpDomain, idpBaseUrl, accessTeamDomain } = resolveIdpConfig();

export default defineConfig({
  worker: {
    name: "j7n-sso-idp",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-12-19",
    compatibilityFlags: ["nodejs_compat", "webcrypto_ed25519_spec_verify"],
    domains: [idpDomain],
    workersDev: false,
    observability: {
      enabled: true,
      headSamplingRate: 1,
      redactQueryString: true,
      traces: {
        enabled: true,
        headSamplingRate: 1,
      },
    },
    exports: {
      AuthCoordinator: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      DB: bindings.d1({
        name: "j7n-sso-db",
        ...(d1DatabaseId ? { id: d1DatabaseId } : {}),
      }),
      AUTH_COORDINATOR: bindings.durableObject({
        worker: "j7n-sso-idp",
        exportName: "AuthCoordinator",
      }),
      ISSUER_URL: bindings.text(idpBaseUrl),
      RP_ID: bindings.text(idpDomain),
      RP_NAME: bindings.text("j7n Zero-Trust SSO"),
      ACCESS_TEAM_DOMAIN: bindings.text(accessTeamDomain),
      OIDC_SIGNING_PRIVATE_JWK: bindings.secret(),
      OIDC_SIGNING_PUBLIC_JWK: bindings.secret(),
      SSO_ENCRYPTION_KEY: bindings.secret(),
      ADMIN_API_TOKEN_HASH: bindings.secret(),
      SSH_CA_ED25519_PKCS8_B64: bindings.secret(),
      SSH_CA_ED25519_PUB_RAW_B64: bindings.secret(),
      SSH_AGENT_TOKEN_HASH: bindings.secret(),
    },
  },
});
