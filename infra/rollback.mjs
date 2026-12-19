import fs from "node:fs";
import {
  KNOWN_IDS,
  SNAPSHOT_PATH,
  cfApi,
  loadEnvLocal,
  readState,
  writeState,
} from "./lib.mjs";

const args = new Set(process.argv.slice(2));
const dryRun = args.has("--dry-run");
const deleteD1 = args.has("--delete-d1");
const deleteWorker = args.has("--delete-worker");

function assertNotProtected(kind, id, protectedSet) {
  if (protectedSet.has(id)) {
    throw new Error(`REFUSING to delete protected ${kind}: ${id}`);
  }
}

async function safeDelete(label, apiPath, protectedSet, id) {
  if (!id) return;
  assertNotProtected(label, id, protectedSet);
  if (dryRun) {
    console.log(`[dry-run] Would DELETE ${apiPath}`);
    return;
  }
  try {
    await cfApi(apiPath, { method: "DELETE" });
    console.log(`Deleted ${label}: ${id}`);
  } catch (err) {
    if (err.status === 404) {
      console.log(`Already absent ${label}: ${id}`);
      return;
    }
    throw err;
  }
}

async function main() {
  const { accountId } = loadEnvLocal();
  const state = readState();
  const snapshot = fs.existsSync(SNAPSHOT_PATH)
    ? JSON.parse(fs.readFileSync(SNAPSHOT_PATH, "utf8"))
    : null;

  const protectedIdps = new Set(KNOWN_IDS.protectedIdpIds);
  const protectedApps = new Set(KNOWN_IDS.protectedAppIds);
  const protectedPolicies = new Set();
  const protectedTokens = new Set();

  if (snapshot?.access) {
    if (Array.isArray(snapshot.access.identity_providers)) {
      for (const x of snapshot.access.identity_providers) protectedIdps.add(x.id);
    }
    if (Array.isArray(snapshot.access.apps)) {
      for (const x of snapshot.access.apps) protectedApps.add(x.id);
    }
    if (Array.isArray(snapshot.access.policies)) {
      for (const x of snapshot.access.policies) protectedPolicies.add(x.id);
    }
    if (Array.isArray(snapshot.access.service_tokens)) {
      for (const x of snapshot.access.service_tokens) protectedTokens.add(x.id);
    }
  }

  // 1. Restore tunnel config if we modified it
  if (
    state.tunnel_origin_access_updated &&
    snapshot?.pilot_tunnel?.configuration?.config
  ) {
    const tunnelId = KNOWN_IDS.pilotTunnelId;
    const origConfig = snapshot.pilot_tunnel.configuration.config;
    if (dryRun) {
      console.log(
        `[dry-run] Would restore tunnel ${tunnelId} config from pre-rollout-snapshot.json`
      );
    } else {
      await cfApi(`/accounts/${accountId}/cfd_tunnel/${tunnelId}/configurations`, {
        method: "PUT",
        body: { config: origConfig },
      });
      console.log(`Restored tunnel ${tunnelId} ingress config from snapshot`);
      state.tunnel_origin_access_updated = false;
      state.tunnel_origin_access_status = "rolled_back";
    }
  }

  // 2. Delete Access Application (must happen before deleting policies/IdP)
  if (state.access_app_id) {
    await safeDelete(
      "access_app",
      `/accounts/${accountId}/access/apps/${state.access_app_id}`,
      protectedApps,
      state.access_app_id
    );
    if (!dryRun) {
      delete state.access_app_id;
      delete state.access_app_aud;
      delete state.access_app_stage;
      delete state.access_app_destinations;
    }
  }

  // 3. Delete reusable Access Policies we created
  for (const field of [
    "access_policy_allow_id",
    "access_policy_otc_allow_id",
    "access_policy_service_auth_id",
  ]) {
    if (state[field]) {
      await safeDelete(
        field,
        `/accounts/${accountId}/access/policies/${state[field]}`,
        protectedPolicies,
        state[field]
      );
      if (!dryRun) delete state[field];
    }
  }

  // 4. Delete Service Token we created
  if (state.service_token_id) {
    await safeDelete(
      "service_token",
      `/accounts/${accountId}/access/service_tokens/${state.service_token_id}`,
      protectedTokens,
      state.service_token_id
    );
    if (!dryRun) {
      delete state.service_token_id;
      delete state.service_token_name;
    }
  }

  // 5. Delete Generic OIDC IdP we created
  if (state.access_idp_id) {
    await safeDelete(
      "access_idp",
      `/accounts/${accountId}/access/identity_providers/${state.access_idp_id}`,
      protectedIdps,
      state.access_idp_id
    );
    if (!dryRun) delete state.access_idp_id;
  }

  // 6. Optional Worker deletion (strictly refuses protected sibling workers)
  if (deleteWorker && state.worker_name) {
    const protectedWorkers = new Set(KNOWN_IDS.protectedWorkers);
    assertNotProtected("worker", state.worker_name, protectedWorkers);
    if (dryRun) {
      console.log(`[dry-run] Would DELETE worker ${state.worker_name}`);
    } else {
      try {
        await cfApi(
          `/accounts/${accountId}/workers/scripts/${state.worker_name}`,
          { method: "DELETE" }
        );
        console.log(`Deleted worker: ${state.worker_name}`);
      } catch (err) {
        if (err.status !== 404) throw err;
        console.log(`Worker already absent: ${state.worker_name}`);
      }
    }
  }

  // 7. Optional D1 deletion (off by default to prevent accidental data loss)
  if (deleteD1 && state.d1_database_id) {
    const protectedD1 = new Set();
    if (Array.isArray(snapshot?.existing_d1_databases)) {
      for (const d of snapshot.existing_d1_databases) protectedD1.add(d.uuid);
    }
    assertNotProtected("d1_database", state.d1_database_id, protectedD1);
    if (dryRun) {
      console.log(`[dry-run] Would DELETE D1 ${state.d1_database_id}`);
    } else {
      try {
        await cfApi(`/accounts/${accountId}/d1/database/${state.d1_database_id}`, {
          method: "DELETE",
        });
        console.log(`Deleted D1 database: ${state.d1_database_id}`);
        delete state.d1_database_id;
      } catch (err) {
        if (err.status !== 404) throw err;
        console.log(`D1 database already absent: ${state.d1_database_id}`);
      }
    }
  }

  if (!dryRun) {
    writeState(state);
    console.log("Rollback complete. Updated infra/state.json.");
  } else {
    console.log("[dry-run] No changes applied.");
  }
}

main().catch((err) => {
  console.error("Rollback failed:", err.message);
  process.exit(1);
});
