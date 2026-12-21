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
export const SVC_PRINCIPAL_PREFIX = "bh-svc.";
export const ANSIBLE_ROUTERS_PRINCIPAL = "j7n-ssh-ansible-routers";
export const ANSIBLE_RO_PRINCIPAL = "j7n-ssh-ansible-ro";
const PRINCIPAL_RE = /^[a-zA-Z0-9._-]{1,96}$/;
const AGENT_ID_RE = /^[a-z2-9]{8,32}$/;
const AGENT_OS_USER_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const SAFE_TAG_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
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
  maxValidBefore?: number;
  clockSkewSeconds?: number;
  sourceAddressCidr?: string;
  allowPty?: boolean;
  allowUserRc?: boolean;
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
  let validBefore = nowNum + ttlNum;
  if (opts.maxValidBefore !== undefined) {
    validBefore = Math.min(validBefore, Math.floor(opts.maxValidBefore));
    if (validBefore <= nowNum) {
      throw new Error("Certificate lifetime cannot extend past parent certificate expiry");
    }
  }

  const nonce = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(nonce);

  const packedPrincipals = sshString(
    concatBytes(opts.principals.map((p) => sshString(p))),
  );

  const criticalOptions: Record<string, string | Uint8Array> = {};
  if (opts.sourceAddressCidr) {
    criticalOptions["source-address"] = sshString(opts.sourceAddressCidr);
  }

  const extensions: Record<string, string | Uint8Array> = {};
  if (opts.allowPty !== false) extensions["permit-pty"] = new Uint8Array(0);
  if (opts.allowUserRc !== false) extensions["permit-user-rc"] = new Uint8Array(0);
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
  serviceName?: string;
  parentSerial?: number;
  runLabel?: string;
}): string {
  const amrTag = opts.amr.length > 0 ? opts.amr.join("+") : "none";
  const parts = [`email=${opts.email}`, `amr=${amrTag}`, `via=${opts.issuedVia}`];
  if (opts.serviceName && SAFE_TAG_RE.test(opts.serviceName)) {
    parts.push(`svc=${opts.serviceName}`);
  }
  if (opts.runLabel && SAFE_TAG_RE.test(opts.runLabel)) {
    parts.push(`run=${opts.runLabel}`);
  }
  if (opts.parentSerial !== undefined && Number.isInteger(opts.parentSerial) && opts.parentSerial > 0) {
    parts.push(`parent=${opts.parentSerial}`);
  }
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

export interface ParsedOpenSshEd25519UserCert {
  serial: bigint;
  keyId: string;
  principals: string[];
  validAfter: bigint;
  validBefore: bigint;
  criticalOptions: Record<string, string>;
  extensions: string[];
  userPubkeyRaw: Uint8Array<ArrayBuffer>;
}

class SshReader {
  private offset = 0;
  private readonly view: DataView;
  private readonly bytes: Uint8Array<ArrayBuffer>;

  constructor(bytes: Uint8Array<ArrayBuffer>) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get remaining(): number {
    return this.bytes.length - this.offset;
  }

  get position(): number {
    return this.offset;
  }

  readUint32(): number {
    if (this.remaining < 4) throw new Error("Truncated SSH uint32");
    const val = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return val;
  }

  readUint64(): bigint {
    if (this.remaining < 8) throw new Error("Truncated SSH uint64");
    const val = this.view.getBigUint64(this.offset, false);
    this.offset += 8;
    return val;
  }

  readStringBytes(): Uint8Array<ArrayBuffer> {
    const len = this.readUint32();
    if (len > this.remaining) throw new Error("Truncated SSH string");
    const out = new Uint8Array(new ArrayBuffer(len));
    out.set(this.bytes.subarray(this.offset, this.offset + len));
    this.offset += len;
    return out;
  }

  readStringText(): string {
    return decoder.decode(this.readStringBytes());
  }
}

function bytesEqualExact(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export async function parseAndVerifyOpenSshEd25519UserCert(
  certLine: string,
  expectedCaPubkeyRaw: Uint8Array,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<ParsedOpenSshEd25519UserCert> {
  if (expectedCaPubkeyRaw.length !== 32) {
    throw new Error("Expected CA Ed25519 public key must be 32 bytes");
  }
  const parts = certLine.trim().split(/\s+/);
  if (parts.length < 2 || parts[0] !== "ssh-ed25519-cert-v01@openssh.com" || !parts[1]) {
    throw new Error("Expected an ssh-ed25519-cert-v01@openssh.com certificate");
  }
  const certBytes = base64Decode(parts[1]);
  const r = new SshReader(certBytes);

  const certTypeStr = r.readStringText();
  if (certTypeStr !== "ssh-ed25519-cert-v01@openssh.com") {
    throw new Error(`Unsupported certificate type: ${certTypeStr}`);
  }
  r.readStringBytes(); // nonce
  const userPubkeyRaw = r.readStringBytes();
  if (userPubkeyRaw.length !== 32) {
    throw new Error("Invalid certificate user public key length");
  }
  const serial = r.readUint64();
  const certType = r.readUint32();
  if (certType !== 1) {
    throw new Error("Only OpenSSH user certificates (type=1) are accepted");
  }
  const keyId = r.readStringText();

  const principalsBuf = r.readStringBytes();
  const pr = new SshReader(principalsBuf);
  const principals: string[] = [];
  while (pr.remaining > 0) {
    const p = pr.readStringText();
    if (!p) throw new Error("Empty principal entry in certificate");
    principals.push(p);
  }
  if (principals.length === 0) {
    throw new Error("Certificate has empty valid principals list");
  }

  const validAfter = r.readUint64();
  const validBefore = r.readUint64();

  const critBuf = r.readStringBytes();
  const cr = new SshReader(critBuf);
  const criticalOptions: Record<string, string> = {};
  let prevCritKey: string | null = null;
  while (cr.remaining > 0) {
    const k = cr.readStringText();
    const vBytes = cr.readStringBytes();
    if (prevCritKey !== null && k <= prevCritKey) {
      throw new Error("Certificate critical options are not strictly sorted");
    }
    prevCritKey = k;
    if (k !== "source-address") {
      throw new Error(`Unsupported critical option: ${k}`);
    }
    const vr = new SshReader(vBytes);
    const sourceAddr = vr.readStringText();
    if (vr.remaining !== 0) {
      throw new Error("Malformed source-address critical option");
    }
    criticalOptions[k] = sourceAddr;
  }

  const extBuf = r.readStringBytes();
  const er = new SshReader(extBuf);
  const extensions: string[] = [];
  let prevExtKey: string | null = null;
  while (er.remaining > 0) {
    const k = er.readStringText();
    er.readStringBytes();
    if (prevExtKey !== null && k <= prevExtKey) {
      throw new Error("Certificate extensions are not strictly sorted");
    }
    prevExtKey = k;
    extensions.push(k);
  }

  r.readStringBytes(); // reserved
  const sigKeyBlob = r.readStringBytes();
  const expectedSigKeyBlob = buildEd25519KeyBlob(expectedCaPubkeyRaw);
  if (!bytesEqualExact(sigKeyBlob, expectedSigKeyBlob)) {
    throw new Error("Certificate was not signed by the trusted CA");
  }

  const tbsEnd = r.position;
  const sigBlob = r.readStringBytes();
  if (r.remaining !== 0) {
    throw new Error("Certificate has trailing bytes");
  }
  const sr = new SshReader(sigBlob);
  const sigAlgo = sr.readStringText();
  if (sigAlgo !== "ssh-ed25519") {
    throw new Error(`Unsupported certificate signature algorithm: ${sigAlgo}`);
  }
  const rawSig = sr.readStringBytes();
  if (rawSig.length !== 64 || sr.remaining !== 0) {
    throw new Error("Invalid Ed25519 certificate signature length");
  }

  const caCryptoKey = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(expectedCaPubkeyRaw),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const tbsBytes = new Uint8Array(new ArrayBuffer(tbsEnd));
  tbsBytes.set(certBytes.subarray(0, tbsEnd));
  const sigValid = await crypto.subtle.verify(
    { name: "Ed25519" },
    caCryptoKey,
    rawSig,
    tbsBytes,
  );
  if (!sigValid) {
    throw new Error("Certificate signature verification failed");
  }

  const nowBig = BigInt(nowSeconds);
  if (nowBig < validAfter) {
    throw new Error("Certificate is not yet valid");
  }
  if (nowBig >= validBefore) {
    throw new Error("Certificate has expired");
  }

  return {
    serial,
    keyId,
    principals,
    validAfter,
    validBefore,
    criticalOptions,
    extensions,
    userPubkeyRaw,
  };
}

const SCOPED_SVC_PRINCIPAL_RE = /^bh-svc\.[a-z2-9]{8,32}\.([a-zA-Z0-9._-]{1,32})$/;
const LINKED_SVC_PRINCIPAL_RE = /^bh-linked\.([a-z2-9]{8,32})\.([a-zA-Z0-9._-]{1,32})$/;

function matchClientPrincipalsForTargetUser(
  clientPrincipals: string[],
  targetUser: string,
  opts: { allowRootLiteral: boolean; linkedAgentId?: string },
): string[] {
  return clientPrincipals.filter((p) => {
    if (!PRINCIPAL_RE.test(p)) return false;
    if (p.startsWith(AGENT_PRINCIPAL_PREFIX)) return false;
    const linkedMatch = LINKED_SVC_PRINCIPAL_RE.exec(p);
    if (linkedMatch) {
      return Boolean(
        opts.linkedAgentId &&
          linkedMatch[1] === opts.linkedAgentId &&
          linkedMatch[2] === targetUser,
      );
    }
    const svcMatch = SCOPED_SVC_PRINCIPAL_RE.exec(p);
    if (svcMatch) return svcMatch[1] === targetUser;
    if (targetUser === "root") {
      return (
        p === "j7n-ssh-root" ||
        p === ANSIBLE_ROUTERS_PRINCIPAL ||
        (opts.allowRootLiteral && p === "root")
      );
    }
    if (targetUser === "ubuntu") {
      return p === "ubuntu" || p === "j7n-ssh-admins" || p === ANSIBLE_RO_PRINCIPAL;
    }
    return p === targetUser || p === "j7n-ssh-admins";
  });
}

export function resolveCertExchangePrincipals(opts: {
  clientPrincipals: string[];
  targetUser: string;
  agentMode: "global" | "linked";
  linkedAgentId?: string;
  linkedAllowedUsers?: string[];
  linkedIsOwner?: boolean;
  linkedAllowGroupRoot?: boolean;
  isServicePrincipal?: boolean;
  ownerIsAdmin?: boolean;
}): { ok: true; principals: string[] } | { ok: false; error: string } {
  const targetUser = opts.targetUser.trim();
  if (!AGENT_OS_USER_RE.test(targetUser)) {
    return { ok: false, error: `Invalid target account: ${targetUser}` };
  }
  if (opts.agentMode === "linked") {
    if (!opts.linkedAgentId || !AGENT_ID_RE.test(opts.linkedAgentId)) {
      return { ok: false, error: "Linked agent ID is invalid." };
    }
    if (!opts.linkedAllowedUsers || !opts.linkedAllowedUsers.includes(targetUser)) {
      return { ok: false, error: `Account "${targetUser}" is not allowed on this linked SSH agent.` };
    }
    if (!opts.linkedIsOwner && targetUser === "root" && !opts.linkedAllowGroupRoot) {
      if (opts.isServicePrincipal === true || !opts.ownerIsAdmin) {
        return {
          ok: false,
          error:
            "Root login on this shared SSH agent is disabled for non-owner group members. The agent owner can enable it on /account.",
        };
      }
    }
    const scoped = buildLinkedAgentPrincipal(opts.linkedAgentId, targetUser);
    const matched = matchClientPrincipalsForTargetUser(opts.clientPrincipals, targetUser, {
      allowRootLiteral: true,
      linkedAgentId: opts.linkedAgentId,
    });
    if (opts.clientPrincipals.includes(scoped) || matched.length > 0) {
      return { ok: true, principals: [scoped] };
    }
    return {
      ok: false,
      error: `Client certificate is not authorized for account "${targetUser}" on this linked SSH agent.`,
    };
  }

  const matched = matchClientPrincipalsForTargetUser(opts.clientPrincipals, targetUser, {
    allowRootLiteral: false,
  });

  if (matched.length === 0) {
    return { ok: false, error: `Client certificate is not authorized for account "${targetUser}".` };
  }
  return { ok: true, principals: Array.from(new Set(matched)) };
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
