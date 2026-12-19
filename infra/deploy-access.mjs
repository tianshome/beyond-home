import fs from "node:fs";
import path from "node:path";
import {
  KNOWN_IDS,
  LOCAL_CONFIG,
  SECRETS_DIR,
  cfApi,
  loadEnvLocal,
  readState,
  writeSecretFile,
  writeState,
} from "./lib.mjs";

const IDP_NAME = "j7n.moe Self-Hosted SSO";
const SERVICE_TOKEN_NAME = "j7n-zero-trust-cli";
const ALLOW_POLICY_NAME = "j7n-sso-members-allow";
const OTC_ALLOW_POLICY_NAME = "j7n-sso-otc-untrusted-allow";
const SA_POLICY_NAME = "j7n-cli-service-auth";
const APP_NAME = "j7n.me Internal Sites (BeyondCorp)";

const IDP_DOMAIN = LOCAL_CONFIG.idpDomain || "auth.example.org";
const IDP_BASE_URL = (LOCAL_CONFIG.idpBaseUrl || `https://${IDP_DOMAIN}`).replace(/\/+$/, "");

const PILOT_DESTINATIONS = LOCAL_CONFIG.pilotDestinations;
const FULL_DESTINATIONS = LOCAL_CONFIG.fullDestinations;

function parseArgs(argv) {
  let stage = null;
  let dryRun = false;
  let rotateServiceToken = false;
  let skipTunnel = false;
  for (const arg of argv) {
    if (arg.startsWith("--stage=")) stage = arg.slice("--stage=".length);
    else if (arg === "--dry-run") dryRun = true;
    else if (arg === "--rotate-service-token") rotateServiceToken = true;
    else if (arg === "--skip-tunnel") skipTunnel = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  if (stage !== "pilot" && stage !== "full") {
    throw new Error("Usage: node infra/deploy-access.mjs --stage=pilot|full [--dry-run] [--rotate-service-token] [--skip-tunnel]");
  }
  return { stage, dryRun, rotateServiceToken, skipTunnel };
}

function assertNotProtected(kind, id, list) {
  if (id && list.includes(id)) {
    throw new Error(`REFUSING to modify protected ${kind}: ${id}`);
  }
}

function loadServiceTokenEnv() {
  const stPath = path.join(SECRETS_DIR, "service-token.env");
  if (!fs.existsSync(stPath)) return null;
  const raw = fs.readFileSync(stPath, "utf8");
  const out = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx === -1) continue;
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  if (!out.CF_ACCESS_CLIENT_ID || !out.CF_ACCESS_CLIENT_SECRET) return null;
  return out;
}

async function ensureOidcIdp(accountId, state, dryRun) {
  const clientPath = path.join(SECRETS_DIR, "cf-access-oidc-client.json");
  const oidcClient = JSON.parse(fs.readFileSync(clientPath, "utf8"));
  const listRes = await cfApi(
    `/accounts/${accountId}/access/identity_providers`
  );
  const existing = (listRes.result || []).find(
    (idp) =>
      (state.access_idp_id && idp.id === state.access_idp_id) ||
      (idp.name === IDP_NAME && idp.type === "oidc")
  );

  const payload = {
    name: IDP_NAME,
    type: "oidc",
    config: {
      client_id: oidcClient.client_id,
      client_secret: oidcClient.client_secret,
      auth_url: `${IDP_BASE_URL}/oauth2/authorize`,
      token_url: `${IDP_BASE_URL}/oauth2/token`,
      certs_url: `${IDP_BASE_URL}/.well-known/jwks.json`,
      pkce_enabled: true,
      email_claim_name: "email",
      claims: ["otc", "groups"],
      scopes: ["openid", "email", "profile"],
    },
  };

  if (existing) {
    assertNotProtected("IdP", existing.id, KNOWN_IDS.protectedIdpIds);
    if (dryRun) {
      console.log(`[dry-run] Would UPDATE OIDC IdP ${existing.id} (${IDP_NAME})`);
      return existing.id;
    }
    const res = await cfApi(
      `/accounts/${accountId}/access/identity_providers/${existing.id}`,
      { method: "PUT", body: payload }
    );
    state.access_idp_id = res.result.id;
    state.access_idp_name = res.result.name;
    writeState(state);
    console.log(`Updated OIDC IdP: id=${res.result.id} name="${res.result.name}"`);
    return res.result.id;
  }

  if (dryRun) {
    console.log(`[dry-run] Would CREATE OIDC IdP "${IDP_NAME}"`);
    return "<NEW_IDP_ID>";
  }
  const res = await cfApi(`/accounts/${accountId}/access/identity_providers`, {
    method: "POST",
    body: payload,
  });
  state.access_idp_id = res.result.id;
  state.access_idp_name = res.result.name;
  writeState(state);
  console.log(`Created OIDC IdP: id=${res.result.id} name="${res.result.name}"`);
  return res.result.id;
}

async function ensureServiceToken(accountId, state, dryRun, rotate) {
  const listRes = await cfApi(`/accounts/${accountId}/access/service_tokens`);
  const existing = (listRes.result || []).find(
    (st) =>
      (state.service_token_id && st.id === state.service_token_id) ||
      st.name === SERVICE_TOKEN_NAME
  );

  const localEnv = loadServiceTokenEnv();

  if (existing && !rotate) {
    if (!localEnv) {
      throw new Error(
        `Service token "${SERVICE_TOKEN_NAME}" (${existing.id}) exists in Cloudflare, but .secrets/service-token.env is missing. Re-run with --rotate-service-token to recreate or restore the env file.`
      );
    }
    state.service_token_id = existing.id;
    state.service_token_name = existing.name;
    if (!dryRun) writeState(state);
    console.log(`Reused Service Token: id=${existing.id} name="${existing.name}"`);
    return existing.id;
  }

  if (dryRun) {
    console.log(
      `[dry-run] Would CREATE Service Token "${SERVICE_TOKEN_NAME}" (duration=8760h)`
    );
    return "<NEW_ST_ID>";
  }

  if (existing && rotate) {
    await cfApi(`/accounts/${accountId}/access/service_tokens/${existing.id}`, {
      method: "DELETE",
    });
    console.log(`Deleted prior Service Token for rotation: id=${existing.id}`);
  }

  const res = await cfApi(`/accounts/${accountId}/access/service_tokens`, {
    method: "POST",
    body: {
      name: SERVICE_TOKEN_NAME,
      duration: "8760h",
    },
  });
  const created = res.result;
  if (!created.client_id || !created.client_secret) {
    throw new Error("Cloudflare did not return client_id/client_secret on service token creation");
  }
  writeSecretFile(
    "service-token.env",
    `CF_ACCESS_CLIENT_ID=${created.client_id}\nCF_ACCESS_CLIENT_SECRET=${created.client_secret}\n`
  );
  state.service_token_id = created.id;
  state.service_token_name = created.name;
  state.service_token_expires_at = created.expires_at || null;
  writeState(state);
  console.log(
    `Created Service Token: id=${created.id} name="${created.name}" (credentials written to .secrets/service-token.env, mode 0600)`
  );
  return created.id;
}

async function ensureReusablePolicy(accountId, state, stateField, payload, dryRun) {
  const listRes = await cfApi(`/accounts/${accountId}/access/policies`);
  const existing = (listRes.result || []).find(
    (p) => (state[stateField] && p.id === state[stateField]) || p.name === payload.name
  );

  if (existing) {
    if (dryRun) {
      console.log(`[dry-run] Would UPDATE reusable policy ${existing.id} (${payload.name})`);
      return existing.id;
    }
    const res = await cfApi(`/accounts/${accountId}/access/policies/${existing.id}`, {
      method: "PUT",
      body: payload,
    });
    if (res.result.reusable !== true) {
      throw new Error(`Policy ${payload.name} (${res.result.id}) is not reusable!`);
    }
    state[stateField] = res.result.id;
    writeState(state);
    console.log(
      `Updated reusable policy: id=${res.result.id} name="${res.result.name}" decision=${res.result.decision} reusable=${res.result.reusable}`
    );
    return res.result.id;
  }

  if (dryRun) {
    console.log(`[dry-run] Would CREATE reusable policy "${payload.name}"`);
    return `<NEW_${stateField}>`;
  }
  const res = await cfApi(`/accounts/${accountId}/access/policies`, {
    method: "POST",
    body: payload,
  });
  if (res.result.reusable !== true) {
    throw new Error(`Policy ${payload.name} (${res.result.id}) was not created with reusable=true!`);
  }
  state[stateField] = res.result.id;
  writeState(state);
  console.log(
    `Created reusable policy: id=${res.result.id} name="${res.result.name}" decision=${res.result.decision} reusable=${res.result.reusable}`
  );
  return res.result.id;
}

async function ensureAccessApp(
  accountId,
  state,
  stage,
  idpId,
  allowPolicyId,
  otcAllowPolicyId,
  saPolicyId,
  dryRun
) {
  const destinations =
    stage === "pilot" ? PILOT_DESTINATIONS : FULL_DESTINATIONS;
  const listRes = await cfApi(`/accounts/${accountId}/access/apps`);
  const existing = (listRes.result || []).find(
    (app) =>
      (state.access_app_id && app.id === state.access_app_id) ||
      app.name === APP_NAME
  );

  const payload = {
    name: APP_NAME,
    type: "self_hosted",
    session_duration: "24h",
    domain: destinations[0].uri,
    destinations,
    allowed_idps: [idpId],
    auto_redirect_to_identity: true,
    eager_redirect_cookie_setting: false,
    policies: [
      { id: allowPolicyId, precedence: 1 },
      { id: otcAllowPolicyId, precedence: 2 },
      { id: saPolicyId, precedence: 3 },
    ],
  };

  if (existing) {
    assertNotProtected("Access App", existing.id, KNOWN_IDS.protectedAppIds);
    if (dryRun) {
      console.log(
        `[dry-run] Would UPDATE Access App ${existing.id} stage=${stage} destinations=${JSON.stringify(destinations.map((d) => d.uri))}`
      );
      return existing;
    }
    const res = await cfApi(`/accounts/${accountId}/access/apps/${existing.id}`, {
      method: "PUT",
      body: payload,
    });
    const app = res.result;
    state.access_app_id = app.id;
    state.access_app_name = app.name;
    state.access_app_aud = app.aud;
    state.access_app_stage = stage;
    state.access_app_destinations = app.destinations || destinations;
    state.tunnel_origin_access_snippet = {
      hostname: KNOWN_IDS.pilotHostname,
      originRequest: {
        access: {
          required: true,
          teamName: "tianshome",
          audTag: [app.aud],
        },
      },
    };
    writeState(state);
    console.log(
      `Updated Access App: id=${app.id} stage=${stage} aud=${app.aud} destinations=${(app.destinations || destinations).map((d) => d.uri).join(", ")}`
    );
    return app;
  }

  if (dryRun) {
    console.log(
      `[dry-run] Would CREATE Access App "${APP_NAME}" stage=${stage} destinations=${JSON.stringify(destinations.map((d) => d.uri))}`
    );
    return null;
  }

  const res = await cfApi(`/accounts/${accountId}/access/apps`, {
    method: "POST",
    body: payload,
  });
  const app = res.result;
  state.access_app_id = app.id;
  state.access_app_name = app.name;
  state.access_app_aud = app.aud;
  state.access_app_stage = stage;
  state.access_app_destinations = app.destinations || destinations;
  state.tunnel_origin_access_snippet = {
    hostname: KNOWN_IDS.pilotHostname,
    originRequest: {
      access: {
        required: true,
        teamName: "tianshome",
        audTag: [app.aud],
      },
    },
  };
  writeState(state);
  console.log(
    `Created Access App: id=${app.id} stage=${stage} aud=${app.aud} destinations=${(app.destinations || destinations).map((d) => d.uri).join(", ")}`
  );
  return app;
}

async function verifyPilot() {
  const target = `https://${KNOWN_IDS.pilotHostname}/`;
  console.log(`Verifying pilot at ${target}...`);

  // Wait briefly for edge propagation (up to 60s)
  let hop1Location = null;
  let hop1Status = null;
  for (let attempt = 1; attempt <= 12; attempt++) {
    const res1 = await fetch(target, { redirect: "manual" });
    hop1Status = res1.status;
    hop1Location = res1.headers.get("location");
    if (
      (hop1Status === 302 || hop1Status === 301 || hop1Status === 307) &&
      hop1Location &&
      hop1Location.includes("tianshome.cloudflareaccess.com")
    ) {
      break;
    }
    console.log(
      `  Attempt ${attempt}/12: status=${hop1Status} location=${hop1Location || "(none)"} — waiting 5s...`
    );
    await new Promise((r) => setTimeout(r, 5000));
  }

  if (!hop1Location || !hop1Location.includes("tianshome.cloudflareaccess.com")) {
    throw new Error(
      `Pilot unauthenticated check failed: status=${hop1Status} location=${hop1Location}`
    );
  }
  console.log(`  Hop 1 OK: ${hop1Status} -> ${hop1Location.split("?")[0]}`);

  const res2 = await fetch(hop1Location, { redirect: "manual" });
  let hop2Location = res2.headers.get("location") || "";
  if (
    (res2.status === 302 || res2.status === 307) &&
    hop2Location.startsWith(`${IDP_BASE_URL}/oauth2/authorize`)
  ) {
    // Direct HTTP redirect
  } else if (res2.status === 200) {
    const body2 = await res2.text();
    const m = body2.match(/https:\/\/auth\.j7n\.moe\/oauth2\/authorize\?[^"'<>]+/);
    if (!m) {
      throw new Error(
        `Pilot hop 2 check failed: status=200 but no ${IDP_DOMAIN}/oauth2/authorize URL found`
      );
    }
    hop2Location = m[0].replaceAll("&amp;", "&");
  } else {
    throw new Error(
      `Pilot hop 2 check failed: status=${res2.status} location=${hop2Location}`
    );
  }
  const authUrl = new URL(hop2Location);
  console.log(
    `  Hop 2 OK: HTTP ${res2.status} -> ${authUrl.origin}${authUrl.pathname} client_id=${authUrl.searchParams.get("client_id")} code_challenge_method=${authUrl.searchParams.get("code_challenge_method")} scope=${authUrl.searchParams.get("scope")}`
  );
  const res3 = await fetch(hop2Location, { redirect: "manual" });
  console.log(
    `  Hop 3 OK (${IDP_DOMAIN}): HTTP ${res3.status} csp=${Boolean(res3.headers.get("content-security-policy"))}`
  );
  if (res3.status !== 200) {
    throw new Error(`Pilot hop 3 check failed: expected 200 from ${IDP_DOMAIN}, got ${res3.status}`);
  }

  // Service token check (never print secrets!)
  const stEnv = loadServiceTokenEnv();
  if (!stEnv) {
    throw new Error("Missing .secrets/service-token.env for pilot service-token check");
  }
  const resSt = await fetch(target, {
    redirect: "manual",
    headers: {
      "CF-Access-Client-Id": stEnv.CF_ACCESS_CLIENT_ID,
      "CF-Access-Client-Secret": stEnv.CF_ACCESS_CLIENT_SECRET,
    },
  });
  console.log(
    `  Service Token check: HTTP ${resSt.status} server=${resSt.headers.get("server") || "(none)"} content-type=${resSt.headers.get("content-type") || "(none)"}`
  );
  if (resSt.status !== 200) {
    throw new Error(`Pilot service token check failed: expected 200, got ${resSt.status}`);
  }
}

async function tryUpdateTunnelOriginAccess(accountId, state, appAud, dryRun) {
  const tunnelId = KNOWN_IDS.pilotTunnelId;
  const targetHost = KNOWN_IDS.pilotHostname;
  try {
    const cur = await cfApi(
      `/accounts/${accountId}/cfd_tunnel/${tunnelId}/configurations`
    );
    const config = structuredClone(cur.result.config);
    const idx = config.ingress.findIndex((r) => r.hostname === targetHost);
    if (idx === -1) {
      throw new Error(`Ingress rule for ${targetHost} not found in tunnel ${tunnelId}`);
    }
    const existingAccess = config.ingress[idx].originRequest?.access;
    if (
      existingAccess?.required === true &&
      existingAccess?.teamName === "tianshome" &&
      Array.isArray(existingAccess?.audTag) &&
      existingAccess.audTag.includes(appAud)
    ) {
      state.tunnel_origin_access_status = "already_configured";
      state.tunnel_origin_access_updated = true;
      writeState(state);
      console.log(`Tunnel originRequest.access already configured for ${targetHost}`);
      return;
    }

    config.ingress[idx] = {
      ...config.ingress[idx],
      originRequest: {
        ...(config.ingress[idx].originRequest || {}),
        access: {
          required: true,
          teamName: "tianshome",
          audTag: [appAud],
        },
      },
    };

    if (dryRun) {
      console.log(
        `[dry-run] Would UPDATE tunnel ${tunnelId} ingress rule [${idx}] (${targetHost}) with originRequest.access`
      );
      return;
    }

    await cfApi(`/accounts/${accountId}/cfd_tunnel/${tunnelId}/configurations`, {
      method: "PUT",
      body: { config },
    });
    state.tunnel_origin_access_status = "updated";
    state.tunnel_origin_access_updated = true;
    writeState(state);
    console.log(
      `Updated tunnel ${tunnelId} ingress rule [${idx}] (${targetHost}) with originRequest.access (all ${config.ingress.length - 1} sibling rules untouched)`
    );
  } catch (err) {
    if (err.status === 403 || err.status === 401) {
      state.tunnel_origin_access_status = `skipped_${err.status}`;
      writeState(state);
      console.log(
        `Skipped tunnel originRequest.access update (HTTP ${err.status} — token lacks Cloudflare Tunnel: Edit). Snippet recorded in infra/state.json.`
      );
      return;
    }
    throw err;
  }
}

async function main() {
  const { stage, dryRun, rotateServiceToken, skipTunnel } = parseArgs(
    process.argv.slice(2)
  );
  const { accountId } = loadEnvLocal();
  const state = readState();

  const idpId = await ensureOidcIdp(accountId, state, dryRun);
  const serviceTokenId = await ensureServiceToken(
    accountId,
    state,
    dryRun,
    rotateServiceToken
  );

  const allowPolicyId = await ensureReusablePolicy(
    accountId,
    state,
    "access_policy_allow_id",
    {
      name: ALLOW_POLICY_NAME,
      decision: "allow",
      session_duration: "24h",
      include: [
        {
          oidc: {
            identity_provider_id: idpId,
            claim_name: "groups",
            claim_value: "j7n-access",
          },
        },
      ],
      exclude: [
        {
          oidc: {
            identity_provider_id: idpId,
            claim_name: "otc",
            claim_value: "true",
          },
        },
      ],
      require: [],
    },
    dryRun
  );

  const otcAllowPolicyId = await ensureReusablePolicy(
    accountId,
    state,
    "access_policy_otc_allow_id",
    {
      name: OTC_ALLOW_POLICY_NAME,
      decision: "allow",
      session_duration: "1h",
      include: [
        {
          oidc: {
            identity_provider_id: idpId,
            claim_name: "groups",
            claim_value: "j7n-access",
          },
        },
      ],
      exclude: [],
      require: [
        {
          oidc: {
            identity_provider_id: idpId,
            claim_name: "otc",
            claim_value: "true",
          },
        },
      ],
    },
    dryRun
  );

  const saPolicyId = await ensureReusablePolicy(
    accountId,
    state,
    "access_policy_service_auth_id",
    {
      name: SA_POLICY_NAME,
      decision: "non_identity",
      session_duration: "24h",
      include: [
        {
          service_token: {
            token_id: serviceTokenId,
          },
        },
      ],
      exclude: [],
      require: [],
    },
    dryRun
  );

  const app = await ensureAccessApp(
    accountId,
    state,
    stage,
    idpId,
    allowPolicyId,
    otcAllowPolicyId,
    saPolicyId,
    dryRun
  );

  if (!dryRun && stage === "pilot") {
    await verifyPilot();
  }

  if (!dryRun && stage === "full" && !skipTunnel && app?.aud) {
    await tryUpdateTunnelOriginAccess(accountId, state, app.aud, dryRun);
  }
}

main().catch((err) => {
  console.error("deploy-access failed:", err.message);
  process.exit(1);
});
