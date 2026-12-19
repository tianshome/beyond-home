import { DurableObject } from "cloudflare:workers";
import { constantTimeEqual } from "./crypto.ts";
import type {
  Env,
  RateLimitResult,
  SshLoginSessionCreateInput,
  SshLoginSessionPublicInfo,
  SshLoginSessionWaitResult,
} from "./types.ts";

type RateLimitRow = {
  count: number;
  reset_at: number;
};

type KvItemRow = {
  payload_json: string;
  expires_at: number;
};

type TotpStepRow = {
  last_step: number;
};

type SshSessionRow = {
  code: string;
  poll_token_hash: string;
  router_name: string;
  target_user: string;
  client_ip: string;
  client_version: string;
  public_key: string;
  status: "pending" | "approved" | "denied" | "consumed";
  result_json: string | null;
  created_at: number;
  expires_at: number;
};

export class AuthCoordinator extends DurableObject<Env> {
  private readonly initialized: boolean;
  private readonly sshWaiters = new Map<string, Set<() => void>>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.initialized = this.initSchema();
  }

  private initSchema(): boolean {
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS rate_limits (
        bucket_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS kv_items (
        kind TEXT NOT NULL,
        key TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (kind, key)
      );
      CREATE TABLE IF NOT EXISTS totp_steps (
        user_id TEXT PRIMARY KEY,
        last_step INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_kv_items_expires ON kv_items(expires_at);
      CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits(reset_at);
      CREATE TABLE IF NOT EXISTS ssh_sessions (
        code TEXT PRIMARY KEY,
        poll_token_hash TEXT NOT NULL,
        router_name TEXT NOT NULL,
        target_user TEXT NOT NULL,
        client_ip TEXT NOT NULL,
        client_version TEXT NOT NULL,
        public_key TEXT NOT NULL,
        status TEXT NOT NULL,
        result_json TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ssh_sessions_expires ON ssh_sessions(expires_at);
    `);
    return true;
  }

  private pruneExpired(nowMs: number): void {
    void this.initialized;
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM rate_limits WHERE reset_at <= ?", nowMs);
    sql.exec("DELETE FROM kv_items WHERE expires_at <= ?", nowMs);
    sql.exec("DELETE FROM ssh_sessions WHERE expires_at <= ?", nowMs);
  }

  private notifySshWaiters(code: string): void {
    const waiters = this.sshWaiters.get(code);
    if (!waiters) return;
    this.sshWaiters.delete(code);
    for (const wake of waiters) {
      wake();
    }
  }

  async checkRateLimit(
    bucketKey: string,
    maxAttempts: number,
    windowMs: number,
  ): Promise<RateLimitResult> {
    const now = Date.now();
    this.pruneExpired(now);
    const sql = this.ctx.storage.sql;

    const existing = sql
      .exec<RateLimitRow>(
        "SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?",
        bucketKey,
      )
      .toArray()[0];

    if (!existing || existing.reset_at <= now) {
      const resetAt = now + windowMs;
      const count = 1;
      sql.exec(
        "INSERT OR REPLACE INTO rate_limits (bucket_key, count, reset_at) VALUES (?, ?, ?)",
        bucketKey,
        count,
        resetAt,
      );
      const allowed = count <= maxAttempts;
      return {
        allowed,
        remaining: Math.max(0, maxAttempts - count),
        resetAt,
        retryAfterSeconds: allowed ? 0 : Math.ceil(windowMs / 1000),
      };
    }

    const nextCount = existing.count + 1;
    sql.exec(
      "UPDATE rate_limits SET count = ? WHERE bucket_key = ?",
      nextCount,
      bucketKey,
    );
    const allowed = nextCount <= maxAttempts;
    return {
      allowed,
      remaining: Math.max(0, maxAttempts - nextCount),
      resetAt: existing.reset_at,
      retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil((existing.reset_at - now) / 1000)),
    };
  }

  async storeChallenge(id: string, payloadJson: string, ttlMs: number): Promise<void> {
    const now = Date.now();
    this.pruneExpired(now);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO kv_items (kind, key, payload_json, expires_at) VALUES ('challenge', ?, ?, ?)",
      id,
      payloadJson,
      now + ttlMs,
    );
  }

  async consumeChallenge(id: string): Promise<string | null> {
    return this.consumeKvItem("challenge", id);
  }

  async storeAuthCode(codeHash: string, payloadJson: string, ttlMs: number): Promise<void> {
    const now = Date.now();
    this.pruneExpired(now);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO kv_items (kind, key, payload_json, expires_at) VALUES ('auth_code', ?, ?, ?)",
      codeHash,
      payloadJson,
      now + ttlMs,
    );
  }

  async consumeAuthCode(codeHash: string): Promise<string | null> {
    return this.consumeKvItem("auth_code", codeHash);
  }

  private consumeKvItem(kind: string, key: string): string | null {
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    const row = sql
      .exec<KvItemRow>(
        "SELECT payload_json, expires_at FROM kv_items WHERE kind = ? AND key = ?",
        kind,
        key,
      )
      .toArray()[0];
    if (!row) {
      return null;
    }
    sql.exec("DELETE FROM kv_items WHERE kind = ? AND key = ?", kind, key);
    if (row.expires_at <= now) {
      return null;
    }
    return row.payload_json;
  }

  async checkAndRecordTotpStep(userId: string, step: number): Promise<boolean> {
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    const existing = sql
      .exec<TotpStepRow>("SELECT last_step FROM totp_steps WHERE user_id = ?", userId)
      .toArray()[0];
    if (existing && step <= existing.last_step) {
      return false;
    }
    sql.exec(
      "INSERT OR REPLACE INTO totp_steps (user_id, last_step, updated_at) VALUES (?, ?, ?)",
      userId,
      step,
      now,
    );
    return true;
  }

  async createSshSession(input: SshLoginSessionCreateInput): Promise<boolean> {
    const now = Date.now();
    this.pruneExpired(now);
    const sql = this.ctx.storage.sql;
    const existing = sql
      .exec<Pick<SshSessionRow, "code" | "expires_at">>(
        "SELECT code, expires_at FROM ssh_sessions WHERE code = ?",
        input.code,
      )
      .toArray()[0];
    if (existing && existing.expires_at > now) {
      return false;
    }
    sql.exec(
      `INSERT OR REPLACE INTO ssh_sessions (
        code, poll_token_hash, router_name, target_user, client_ip, client_version,
        public_key, status, result_json, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?)`,
      input.code,
      input.pollTokenHash,
      input.routerName,
      input.targetUser,
      input.clientIp,
      input.clientVersion,
      input.publicKey,
      now,
      now + input.ttlMs,
    );
    return true;
  }

  async getSshSession(code: string): Promise<SshLoginSessionPublicInfo | null> {
    void this.initialized;
    const row = this.ctx.storage.sql
      .exec<SshSessionRow>("SELECT * FROM ssh_sessions WHERE code = ?", code)
      .toArray()[0];
    if (!row) return null;
    const now = Date.now();
    return {
      code: row.code,
      routerName: row.router_name,
      targetUser: row.target_user,
      clientIp: row.client_ip,
      clientVersion: row.client_version,
      publicKey: row.public_key,
      status: row.expires_at <= now ? "expired" : row.status,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  async resolveSshSession(
    code: string,
    decision: "approved" | "denied",
    resultJson: string | null,
  ): Promise<boolean> {
    void this.initialized;
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    const row = sql
      .exec<Pick<SshSessionRow, "status" | "expires_at">>(
        "SELECT status, expires_at FROM ssh_sessions WHERE code = ?",
        code,
      )
      .toArray()[0];
    if (!row || row.expires_at <= now || row.status !== "pending") {
      return false;
    }
    sql.exec(
      "UPDATE ssh_sessions SET status = ?, result_json = ? WHERE code = ? AND status = 'pending'",
      decision,
      decision === "approved" ? resultJson : null,
      code,
    );
    this.notifySshWaiters(code);
    return true;
  }

  private inspectSshWaitRow(row: SshSessionRow | undefined, nowMs: number): SshLoginSessionWaitResult {
    if (!row) return { status: "not_found" };
    if (row.expires_at <= nowMs) return { status: "expired" };
    if (row.status === "denied") return { status: "denied" };
    if (row.status === "consumed") return { status: "not_found" };
    if (row.status === "approved") {
      this.ctx.storage.sql.exec(
        "UPDATE ssh_sessions SET status = 'consumed', result_json = NULL WHERE code = ? AND status = 'approved'",
        row.code,
      );
      return { status: "approved", resultJson: row.result_json };
    }
    return { status: "pending" };
  }

  async waitSshSession(
    code: string,
    pollTokenHash: string,
    waitMs: number,
  ): Promise<SshLoginSessionWaitResult> {
    void this.initialized;
    const sql = this.ctx.storage.sql;
    const readRow = (): SshSessionRow | undefined =>
      sql.exec<SshSessionRow>("SELECT * FROM ssh_sessions WHERE code = ?", code).toArray()[0];

    const initial = readRow();
    if (!initial) {
      return { status: "not_found" };
    }
    if (!(await constantTimeEqual(initial.poll_token_hash, pollTokenHash))) {
      return { status: "unauthorized" };
    }
    const now = Date.now();
    const initialState = this.inspectSshWaitRow(initial, now);
    if (initialState.status !== "pending") {
      return initialState;
    }

    const clampedWaitMs = Math.min(
      Math.max(Math.floor(Number.isFinite(waitMs) ? waitMs : 0), 0),
      20_000,
      Math.max(0, initial.expires_at - now),
    );
    if (clampedWaitMs > 0) {
      await new Promise<void>((resolve) => {
        let settled = false;
        let timer: ReturnType<typeof setTimeout> | undefined;
        const finish = () => {
          if (settled) return;
          settled = true;
          if (timer !== undefined) clearTimeout(timer);
          const set = this.sshWaiters.get(code);
          if (set) {
            set.delete(finish);
            if (set.size === 0) this.sshWaiters.delete(code);
          }
          resolve();
        };
        let set = this.sshWaiters.get(code);
        if (!set) {
          set = new Set();
          this.sshWaiters.set(code, set);
        }
        set.add(finish);
        timer = setTimeout(finish, clampedWaitMs);
      });
    }

    return this.inspectSshWaitRow(readRow(), Date.now());
  }
}
