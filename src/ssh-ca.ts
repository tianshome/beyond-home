import { base64UrlEncode, sha256Bytes } from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const SSH_CERT_DEFAULT_TTL_SECONDS = 3600;
export const SSH_CERT_MIN_TTL_SECONDS = 60;
export const SSH_CERT_MAX_TTL_SECONDS = 43_200;
export const SSH_AGENT_CERT_TTL_SECONDS = 120;
export const SSH_AGENT_SESSION_TTL_SECONDS = 300;
export const SSH_CA_COMMENT = "j7n-ssh-user-ca@auth.example.org";
export const SSH_FRESH_MFA_SECONDS = 3600;

export const AGENT_PRINCIPAL_PREFIX = "bh-agent.";
const PRINCIPAL_RE = /^[a-zA-Z0-9._-]{1,96}$/;
const AGENT_ID_RE = /^[a-z2-9]{8,32}$/;
const AGENT_OS_USER_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const MFA_AMR_SET = new Set(["hwk", "otp", "passkey", "u2f", "totp"]);

function concatBytes(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const p of parts) total += p.length;
  const buf = new ArrayBuffer(total);
  const out = new Uint8Array(buf);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function uint32BE(n: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, n >>> 0, false);
  return new Uint8Array(buf);
}

function uint64BE(n: bigint): Uint8Array<ArrayBuffer> {
  if (n < 0n || n > 0xffffffffffffffffn) {
    throw new RangeError("uint64 out of range");
  }
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, n, false);
  return new Uint8Array(buf);
}

function sshString(data: Uint8Array | string): Uint8Array<ArrayBuffer> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return concatBytes([uint32BE(bytes.length), bytes]);
}

function sshNameValueMap(entries: Record<string, string | Uint8Array>): Uint8Array<ArrayBuffer> {
  // PROTOCOL.certkeys requires critical options & extensions sorted lexically by byte order.
  const keys = Object.keys(entries).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const packed = concatBytes(
    keys.flatMap((k) => [sshString(k), sshString(entries[k] ?? new Uint8Array(0))]),
  );
  return sshString(packed);
}

function base64Encode(bytes: Uint8Array): string {
  let bin = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(bin);
}

function base64Decode(b64: string): Uint8Array<ArrayBuffer> {
  const cleaned = b64.replace(/\s+/g, "");
  const bin = atob(cleaned);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function clampSshCertTtl(ttlSeconds?: number): number {
  const raw = typeof ttlSeconds === "number" && Number.isFinite(ttlSeconds)
    ? Math.floor(ttlSeconds)
    : SSH_CERT_DEFAULT_TTL_SECONDS;
  return Math.min(Math.max(raw, SSH_CERT_MIN_TTL_SECONDS), SSH_CERT_MAX_TTL_SECONDS);
}

export function hasMfaAmr(amr: string[]): boolean {
  return amr.some((entry) => MFA_AMR_SET.has(entry));
}

export function isFreshMfaSession(
  authTime: number,
  amr: string[],
  nowSeconds = Math.floor(Date.now() / 1000),
): boolean {
  if (!Number.isFinite(authTime) || authTime <= 0) return false;
  if (nowSeconds - authTime > SSH_FRESH_MFA_SECONDS) return false;
  return hasMfaAmr(amr);
}

export function buildEd25519KeyBlob(pubkeyRaw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (pubkeyRaw.length !== 32) {
    throw new Error("Ed25519 public key must be 32 raw bytes");
  }
  return concatBytes([sshString("ssh-ed25519"), sshString(pubkeyRaw)]);
}

export function formatOpenSshEd25519Pubkey(
  pubkeyRaw: Uint8Array,
  comment = SSH_CA_COMMENT,
): string {
  const blob = buildEd25519KeyBlob(pubkeyRaw);
  return `ssh-ed25519 ${base64Encode(blob)} ${comment}\n`;
}

export async function computeOpenSshFingerprint(pubkeyRaw: Uint8Array): Promise<string> {
  const blob = buildEd25519KeyBlob(pubkeyRaw);
  const digest = await sha256Bytes(blob);
  return `SHA256:${base64Encode(digest).replace(/=+$/g, "")}`;
}

export function parseOpenSshEd25519Pubkey(line: string): Uint8Array<ArrayBuffer> {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2 || parts[0] !== "ssh-ed25519" || !parts[1]) {
    throw new Error("Expected an ssh-ed25519 public key");
  }
  const blob = base64Decode(parts[1]);
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  if (blob.length < 8) {
    throw new Error("Truncated SSH public key blob");
  }
  const typeLen = view.getUint32(0, false);
  const typeEnd = 4 + typeLen;
  if (typeEnd + 4 > blob.length) {
    throw new Error("Malformed SSH key type");
  }
  const typeStr = decoder.decode(blob.subarray(4, typeEnd));
  if (typeStr !== "ssh-ed25519") {
    throw new Error(`Unsupported inner key type: ${typeStr}`);
  }
  const pkLen = view.getUint32(typeEnd, false);
  if (pkLen !== 32 || typeEnd + 4 + pkLen !== blob.length) {
    throw new Error("Invalid Ed25519 public key length (must be 32 bytes)");
  }
  const buf = new ArrayBuffer(32);
  const out = new Uint8Array(buf);
  out.set(blob.subarray(typeEnd + 4, typeEnd + 4 + 32));
  return out;
}

export async function importEd25519CaKeys(
  pkcs8Base64: string,
  publicKeyRawBase64: string,
): Promise<{ privateKey: CryptoKey; caPubkeyRaw: Uint8Array<ArrayBuffer> }> {
  const pkcs8Bytes = base64Decode(pkcs8Base64);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8Bytes,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const caPubkeyRaw = base64Decode(publicKeyRawBase64);
  if (caPubkeyRaw.length !== 32) {
    throw new Error("CA Ed25519 public key must be 32 raw bytes");
  }
  return { privateKey, caPubkeyRaw };
}

export function getAllowedPrincipalsForGroups(groups: string[], username: string): string[] {
  const allowed = new Set<string>();
  const isAdmin = groups.includes("admins");
  const isAccess = groups.includes("j7n-access");
  const safeUsername =
    PRINCIPAL_RE.test(username) && !username.startsWith(AGENT_PRINCIPAL_PREFIX)
      ? username
      : null;

  if (isAdmin) {
    allowed.add("j7n-ssh-root");
    allowed.add("j7n-ssh-admins");
    allowed.add("ubuntu");
    if (safeUsername) allowed.add(safeUsername);
  } else if (isAccess) {
    allowed.add("ubuntu");
    if (safeUsername) allowed.add(safeUsername);
  }
  return Array.from(allowed);
}

export function resolveAuthorizedPrincipals(
  groups: string[],
  username: string,
  requested?: string[] | null,
): { ok: true; principals: string[]; isAdminGrant: boolean } | { ok: false; error: string } {
  const allowed = getAllowedPrincipalsForGroups(groups, username);
  if (allowed.length === 0) {
    return { ok: false, error: "User is not a member of any SSH-authorized group." };
  }
  const allowedSet = new Set(allowed);
  const requestedList = Array.isArray(requested)
    ? Array.from(new Set(requested.map((p) => p.trim()).filter(Boolean)))
    : [];

  if (requestedList.length === 0) {
    const isAdminGrant = groups.includes("admins");
    return { ok: true, principals: allowed, isAdminGrant };
  }

  for (const principal of requestedList) {
    if (principal.startsWith(AGENT_PRINCIPAL_PREFIX)) {
      return {
        ok: false,
        error: "Reserved agent-scoped principal cannot be requested directly.",
      };
    }
    if (!PRINCIPAL_RE.test(principal)) {
      return { ok: false, error: `Invalid principal name: ${principal}` };
    }
    if (!allowedSet.has(principal)) {
      return { ok: false, error: `Principal not authorized for user groups: ${principal}` };
    }
  }

  const isAdminGrant = requestedList.some(
    (p) => p === "j7n-ssh-root" || p === "j7n-ssh-admins",
  );
  return { ok: true, principals: requestedList, isAdminGrant };
}

export function resolveTargetUserPrincipals(
  groups: string[],
  username: string,
  targetUser: string,
): { ok: true; principals: string[]; isAdminGrant: boolean } | { ok: false; error: string } {
  const trimmed = targetUser.trim();
  if (!PRINCIPAL_RE.test(trimmed)) {
    return { ok: false, error: `Invalid target account name: ${trimmed}` };
  }
  let requested: string[];
  if (trimmed === "root") {
    requested = ["j7n-ssh-root"];
  } else if (trimmed === "ubuntu") {
    requested = groups.includes("admins") ? ["ubuntu", "j7n-ssh-admins"] : ["ubuntu"];
  } else {
    requested = [trimmed];
  }
  return resolveAuthorizedPrincipals(groups, username, requested);
}

export interface SignUserCertOptions {
  userPubkeyRaw: Uint8Array;
  caPrivateKey: CryptoKey;
  caPubkeyRaw: Uint8Array;
  serial: bigint;
  keyId: string;
  principals: string[];
  ttlSeconds?: number;
  clockSkewSeconds?: number;
  sourceAddressCidr?: string;
  allowAgentForwarding?: boolean;
  allowPortForwarding?: boolean;
  allowX11Forwarding?: boolean;
  comment?: string;
  nowSeconds?: number;
}

export interface SignedSshCertResult {
  certificate: string;
  validAfter: number;
  validBefore: number;
  keyId: string;
  principals: string[];
  fingerprint: string;
}

export async function signOpenSshEd25519UserCert(
  opts: SignUserCertOptions,
): Promise<SignedSshCertResult> {
  if (opts.userPubkeyRaw.length !== 32) {
    throw new Error("userPubkeyRaw must be 32 bytes");
  }
  if (opts.principals.length === 0) {
    // CRITICAL: empty valid_principals grants access as ANY local user including root!
    throw new Error("Refusing to sign certificate with empty principals list");
  }
  for (const p of opts.principals) {
    if (!PRINCIPAL_RE.test(p)) {
      throw new Error(`Invalid principal name: ${p}`);
    }
  }

  const nowNum = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewNum = opts.clockSkewSeconds ?? 60;
  const ttlNum = clampSshCertTtl(opts.ttlSeconds);
  const validAfter = nowNum - skewNum;
  const validBefore = nowNum + ttlNum;

  const nonce = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(nonce);

  const packedPrincipals = sshString(
    concatBytes(opts.principals.map((p) => sshString(p))),
  );

  const criticalOptions: Record<string, string | Uint8Array> = {};
  if (opts.sourceAddressCidr) {
    criticalOptions["source-address"] = sshString(opts.sourceAddressCidr);
  }

  const extensions: Record<string, string | Uint8Array> = {
    "permit-pty": new Uint8Array(0),
    "permit-user-rc": new Uint8Array(0),
  };
  if (opts.allowX11Forwarding) extensions["permit-X11-forwarding"] = new Uint8Array(0);
  if (opts.allowAgentForwarding) extensions["permit-agent-forwarding"] = new Uint8Array(0);
  if (opts.allowPortForwarding) extensions["permit-port-forwarding"] = new Uint8Array(0);

  const signatureKeyBlob = buildEd25519KeyBlob(opts.caPubkeyRaw);

  const tbs = concatBytes([
    sshString("ssh-ed25519-cert-v01@openssh.com"),
    sshString(nonce),
    sshString(opts.userPubkeyRaw),
    uint64BE(opts.serial),
    uint32BE(1), // 1 = SSH_CERT_TYPE_USER
    sshString(opts.keyId),
    packedPrincipals,
    uint64BE(BigInt(validAfter)),
    uint64BE(BigInt(validBefore)),
    sshNameValueMap(criticalOptions),
    sshNameValueMap(extensions),
    sshString(new Uint8Array(0)),
    sshString(signatureKeyBlob),
  ]);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, opts.caPrivateKey, tbs),
  );
  if (rawSig.length !== 64) {
    throw new Error(`Unexpected Ed25519 signature length: ${rawSig.length}`);
  }

  const wireSig = concatBytes([sshString("ssh-ed25519"), sshString(rawSig)]);
  const fullCert = concatBytes([tbs, sshString(wireSig)]);
  const comment = opts.comment ?? opts.keyId;
  const fingerprint = await computeOpenSshFingerprint(opts.userPubkeyRaw);
  return {
    certificate: `ssh-ed25519-cert-v01@openssh.com ${base64Encode(fullCert)} ${comment}\n`,
    validAfter,
    validBefore,
    keyId: opts.keyId,
    principals: opts.principals,
    fingerprint,
  };
}

export function buildCertKeyId(opts: {
  email: string;
  amr: string[];
  issuedVia: string;
  serial: number;
  routerName?: string;
  agentId?: string;
  clientIp?: string;
}): string {
  const amrTag = opts.amr.length > 0 ? opts.amr.join("+") : "none";
  const parts = [`email=${opts.email}`, `amr=${amrTag}`, `via=${opts.issuedVia}`];
  if (opts.agentId && AGENT_ID_RE.test(opts.agentId)) {
    parts.push(`agent=${opts.agentId}`);
  }
  if (opts.routerName && PRINCIPAL_RE.test(opts.routerName)) {
    parts.push(`host=${opts.routerName}`);
  }
  if (opts.clientIp) {
    const safeIp = opts.clientIp.replace(/[^0-9a-fA-F:.]/g, "").slice(0, 45);
    if (safeIp) {
      parts.push(`ip=${safeIp}`);
    }
  }
  parts.push(`serial=${opts.serial}`);
  return parts.join(",");
}

// OpenSSH PROTOCOL.krl constants
const KRL_MAGIC = new Uint8Array([0x53, 0x53, 0x48, 0x4b, 0x52, 0x4c, 0x0a, 0x00]); // "SSHKRL\n\0"
const KRL_FORMAT_VERSION = 1;
const KRL_SECTION_CERTIFICATES = 1;
const KRL_SECTION_CERT_SERIAL_LIST = 0x20;

export function buildOpenSshKrl(opts: {
  caPubkeyRaw: Uint8Array;
  revokedSerials: Array<number | bigint>;
  generatedDateSeconds?: number;
  krlVersion?: bigint;
  comment?: string;
}): Uint8Array<ArrayBuffer> {
  const generated = opts.generatedDateSeconds ?? Math.floor(Date.now() / 1000);
  const version = opts.krlVersion ?? BigInt(generated);
  const comment = opts.comment ?? "beyond-home-ssh-ca";

  const serialSet = new Set<bigint>();
  for (const raw of opts.revokedSerials) {
    const n = typeof raw === "bigint" ? raw : BigInt(Math.trunc(raw));
    if (n > 0n && n <= 0xffffffffffffffffn) {
      serialSet.add(n);
    }
  }
  const sortedSerials = Array.from(serialSet).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const parts: Uint8Array[] = [
    KRL_MAGIC,
    uint32BE(KRL_FORMAT_VERSION),
    uint64BE(version),
    uint64BE(BigInt(generated)),
    uint64BE(0n), // flags
    sshString(new Uint8Array(0)), // reserved
    sshString(comment),
  ];

  if (sortedSerials.length > 0) {
    const caKeyBlob = buildEd25519KeyBlob(opts.caPubkeyRaw);
    const serialListPayload = concatBytes(sortedSerials.map((s) => uint64BE(s)));
    const certSectionData = concatBytes([
      sshString(caKeyBlob),
      sshString(new Uint8Array(0)), // reserved
      new Uint8Array([KRL_SECTION_CERT_SERIAL_LIST]),
      sshString(serialListPayload),
    ]);
    parts.push(new Uint8Array([KRL_SECTION_CERTIFICATES]));
    parts.push(sshString(certSectionData));
  }

  return concatBytes(parts);
}

export function generateSshAgentId(): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const maxUnbiased = 256 - (256 % alphabet.length);
  const chars: string[] = [];
  while (chars.length < 16) {
    const buf = new Uint8Array(32);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < 16; i++) {
      const b = buf[i] ?? 255;
      if (b < maxUnbiased) {
        chars.push(alphabet[b % alphabet.length] ?? "a");
      }
    }
  }
  return chars.join("");
}

export function buildLinkedAgentPrincipal(agentId: string, targetUser: string): string {
  if (!AGENT_ID_RE.test(agentId)) {
    throw new Error(`Invalid SSH agent ID: ${agentId}`);
  }
  if (!AGENT_OS_USER_RE.test(targetUser)) {
    throw new Error(`Invalid target OS username: ${targetUser}`);
  }
  return `${AGENT_PRINCIPAL_PREFIX}${agentId}.${targetUser}`;
}

export function generateDeviceUserCode(): string {
  // Exact 28-char RFC 8628-friendly consonant/digit alphabet (rejection sampling for zero bias).
  const alphabet = "BCDFGHJKLMNPQRSTVWXZ23456789";
  const maxUnbiased = 256 - (256 % alphabet.length); // 252
  const chars: string[] = [];
  while (chars.length < 8) {
    const buf = new Uint8Array(16);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < 8; i++) {
      const b = buf[i] ?? 255;
      if (b < maxUnbiased) {
        chars.push(alphabet[b % alphabet.length] ?? "B");
      }
    }
  }
  return `${chars.slice(0, 4).join("")}-${chars.slice(4, 8).join("")}`;
}

export function normalizeUserCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function encodeDeviceCode(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}
