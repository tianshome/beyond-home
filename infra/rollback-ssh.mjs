import fs from "node:fs";
import path from "node:path";
import { INFRA_DIR, cfApi, loadEnvLocal, readState, writeState } from "./lib.mjs";

const SSH_SNAPSHOT_PATH = path.join(INFRA_DIR, "pre-ssh-tunnels-snapshot.json");
const dryRun = process.argv.includes("--dry-run");

async function main() {
  const { accountId } = loadEnvLocal();
  const state = readState();
  if (!fs.existsSync(SSH_SNAPSHOT_PATH)) {
    throw new Error("Missing infra/pre-ssh-tunnels-snapshot.json");
  }
  const snapshot = JSON.parse(fs.readFileSync(SSH_SNAPSHOT_PATH, "utf8"));

  // 1. Delete only DNS records we created
  for (const [hostname, meta] of Object.entries(state.ssh_dns_records || {})) {
    if (!meta?.created_by_us || !meta?.record_id || !meta?.zone_id) continue;
    const apiPath = `/zones/${meta.zone_id}/dns_records/${meta.record_id}`;
    if (dryRun) {
      console.log(`[dry-run] Would DELETE DNS ${hostname} (${apiPath})`);
    } else {
      try {
        await cfApi(apiPath, { method: "DELETE" });
        console.log(`Deleted DNS CNAME ${hostname} (${meta.record_id})`);
      } catch (err) {
        if (err.status !== 404) throw err;
        console.log(`DNS CNAME already absent: ${hostname}`);
      }
      delete state.ssh_dns_records[hostname];
    }
  }

  // 2. Restore tunnel configs from pre-ssh-tunnels-snapshot.json
  const restoredTunnels = new Set();
  for (const [hostname, meta] of Object.entries(state.ssh_tunnels || {})) {
    if (!meta?.added_by_us || !meta?.tunnel_id) continue;
    if (restoredTunnels.has(meta.tunnel_id)) {
      if (!dryRun) delete state.ssh_tunnels[hostname];
      continue;
    }
    const origConfig =
      snapshot.tunnels?.[meta.tunnel_id]?.configuration?.config;
    if (!origConfig) {
      throw new Error(`No snapshot config found for tunnel ${meta.tunnel_id}`);
    }
    if (dryRun) {
      console.log(
        `[dry-run] Would restore tunnel ${meta.tunnel_id} (${meta.tunnel_name}) to pre-SSH snapshot (${origConfig.ingress.length} rules)`
      );
    } else {
      await cfApi(
        `/accounts/${accountId}/cfd_tunnel/${meta.tunnel_id}/configurations`,
        {
          method: "PUT",
          body: { config: origConfig },
        }
      );
      console.log(
        `Restored tunnel ${meta.tunnel_id} (${meta.tunnel_name}) to pre-SSH snapshot (${origConfig.ingress.length} rules)`
      );
      delete state.ssh_tunnels[hostname];
    }
    restoredTunnels.add(meta.tunnel_id);
  }

  if (!dryRun) {
    writeState(state);
    console.log("Track 2 SSH rollback complete.");
  } else {
    console.log("[dry-run] No changes applied.");
  }
}

main().catch((err) => {
  console.error("rollback-ssh failed:", err.message);
  process.exit(1);
});
