const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_SALT_BYTES = 16;
const PBKDF2_HASH_BITS = 256;
const RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 chars (exact power of 2, zero bias)

export interface EcJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  d?: string;
  kid?: string;
  alg?: string;
  use?: string;
  key_ops?: string[];
  ext?: boolean;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "").replace(/=+$/g, "");
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + "=".repeat(padLen);
  const binary = atob(padded);
  const buf = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const data = typeof input === "string" ? textEncoder.encode(input) : input;
  const copy = new Uint8Array(new ArrayBuffer(data.byteLength));
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return toHex(await sha256Bytes(input));
}

export async function sha256Base64Url(input: string | Uint8Array): Promise<string> {
  return base64UrlEncode(await sha256Bytes(input));
}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  const subtleWithTiming = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (x: ArrayBufferView | ArrayBuffer, y: ArrayBufferView | ArrayBuffer) => boolean;
  };
  if (typeof subtleWithTiming.timingSafeEqual === "function") {
    return subtleWithTiming.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Constant-time string comparison. Hashing both inputs with SHA-256 ensures
 * fixed 32-byte digest comparison without leaking input length.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return timingSafeEqualBytes(ha, hb);
}

export function randomToken(byteLength = 32): string {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

export function randomId(): string {
  return crypto.randomUUID();
}

export async function hashPassword(
  password: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<string> {
  const salt = new Uint8Array(new ArrayBuffer(PBKDF2_SALT_BYTES));
  crypto.getRandomValues(salt);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-512",
      salt,
      iterations,
    },
    keyMaterial,
    PBKDF2_HASH_BITS,
  );
  const derived = new Uint8Array(bits);
  return `pbkdf2-sha512$${iterations}$${base64UrlEncode(salt)}$${base64UrlEncode(derived)}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2-sha512") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 500_000) {
    return false;
  }
  const saltB64 = parts[2];
  const expectedB64 = parts[3];
  if (!saltB64 || !expectedB64) return false;
  let salt: Uint8Array<ArrayBuffer>;
  let expected: Uint8Array<ArrayBuffer>;
  try {
    salt = base64UrlDecode(saltB64);
    expected = base64UrlDecode(expectedB64);
  } catch {
    return false;
  }
  if (salt.length < 8 || expected.length < 16) return false;
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-512",
      salt,
      iterations,
    },
    keyMaterial,
    expected.length * 8,
  );
  return timingSafeEqualBytes(new Uint8Array(bits), expected);
}

async function importAesKey(keyBase64Url: string): Promise<CryptoKey> {
  const raw = base64UrlDecode(keyBase64Url);
  if (raw.byteLength !== 32) {
    throw new Error("SSO_ENCRYPTION_KEY must decode to 32 bytes for AES-256-GCM");
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptSecret(plaintext: string, keyBase64Url: string): Promise<string> {
  const key = await importAesKey(keyBase64Url);
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    textEncoder.encode(plaintext),
  );
  return `v1:${base64UrlEncode(iv)}:${base64UrlEncode(new Uint8Array(ciphertext))}`;
}

export async function decryptSecret(encoded: string, keyBase64Url: string): Promise<string> {
  const parts = encoded.split(":");
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) {
    throw new Error("Unsupported encrypted secret format");
  }
  const key = await importAesKey(keyBase64Url);
  const iv = base64UrlDecode(parts[1]);
  const ciphertext = base64UrlDecode(parts[2]);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return textDecoder.decode(plaintext);
}

export function normalizePublicJwk(rawJwk: EcJwk): EcJwk {
  if (rawJwk.kty !== "EC" || rawJwk.crv !== "P-256" || !rawJwk.x || !rawJwk.y) {
    throw new Error("OIDC_SIGNING_PUBLIC_JWK must be an EC P-256 JWK");
  }
  const out: EcJwk = {
    kty: "EC",
    crv: "P-256",
    x: rawJwk.x,
    y: rawJwk.y,
    use: "sig",
    alg: "ES256",
  };
  if (rawJwk.kid) out.kid = rawJwk.kid;
  return out;
}

export function parseJwk(raw: string): EcJwk {
  return JSON.parse(raw) as EcJwk;
}

export async function signJwtEs256(
  payload: Record<string, unknown>,
  privateJwk: EcJwk,
  kidOverride?: string,
): Promise<string> {
  const kid = kidOverride ?? privateJwk.kid;
  const header: Record<string, string> = { alg: "ES256", typ: "JWT" };
  if (kid) header.kid = kid;
  const signingInput =
    `${base64UrlEncode(textEncoder.encode(JSON.stringify(header)))}.` +
    `${base64UrlEncode(textEncoder.encode(JSON.stringify(payload)))}`;

  const importable: JsonWebKey = {
    kty: privateJwk.kty,
    crv: privateJwk.crv,
    x: privateJwk.x,
    y: privateJwk.y,
    d: privateJwk.d,
    ext: true,
    key_ops: ["sign"],
  };
  const key = await crypto.subtle.importKey(
    "jwk",
    importable,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    textEncoder.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

export interface VerifyJwtOptions {
  issuer?: string;
  audience?: string;
  nowSeconds?: number;
  clockSkewSeconds?: number;
}

export async function verifyJwtEs256(
  token: string,
  publicJwk: EcJwk,
  opts: VerifyJwtOptions = {},
): Promise<{ valid: boolean; header?: Record<string, unknown>; payload?: Record<string, unknown> }> {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false };
  }
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  let signature: Uint8Array<ArrayBuffer>;
  try {
    header = JSON.parse(textDecoder.decode(base64UrlDecode(parts[0]))) as Record<string, unknown>;
    payload = JSON.parse(textDecoder.decode(base64UrlDecode(parts[1]))) as Record<string, unknown>;
    signature = base64UrlDecode(parts[2]);
  } catch {
    return { valid: false };
  }
  if (header.alg !== "ES256") return { valid: false };
  if (publicJwk.kid && header.kid && header.kid !== publicJwk.kid) return { valid: false };

  const importable: JsonWebKey = {
    kty: publicJwk.kty,
    crv: publicJwk.crv,
    x: publicJwk.x,
    y: publicJwk.y,
    ext: true,
    key_ops: ["verify"],
  };
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "jwk",
      importable,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    return { valid: false };
  }
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signature,
    textEncoder.encode(`${parts[0]}.${parts[1]}`),
  );
  if (!ok) return { valid: false };

  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 30;
  if (typeof payload.exp === "number" && now > payload.exp + skew) return { valid: false };
  if (typeof payload.nbf === "number" && now + skew < payload.nbf) return { valid: false };
  if (opts.issuer && payload.iss !== opts.issuer) return { valid: false };
  if (opts.audience) {
    const aud = payload.aud;
    const matches =
      aud === opts.audience || (Array.isArray(aud) && aud.includes(opts.audience));
    if (!matches) return { valid: false };
  }
  return { valid: true, header, payload };
}

export interface ClientAssertionJwk {
  kty: "EC" | "OKP";
  crv: "P-256" | "Ed25519";
  x: string;
  y?: string;
  kid?: string;
  alg?: "ES256" | "EdDSA";
  use?: "sig";
}

const JTI_RE = /^[A-Za-z0-9._-]{8,128}$/;

export function normalizeClientAssertionPublicJwk(raw: unknown): ClientAssertionJwk {
  if (!raw || typeof raw !== "object") {
    throw new Error("publicJwk must be a JSON object.");
  }
  const jwk = raw as Record<string, unknown>;
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    if (typeof jwk.x !== "string" || !jwk.x || typeof jwk.y !== "string" || !jwk.y) {
      throw new Error("EC P-256 publicJwk requires x and y coordinates.");
    }
    const out: ClientAssertionJwk = {
      kty: "EC",
      crv: "P-256",
      x: jwk.x,
      y: jwk.y,
      alg: "ES256",
      use: "sig",
    };
    if (typeof jwk.kid === "string" && jwk.kid.trim()) out.kid = jwk.kid.trim().slice(0, 64);
    return out;
  }
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    if (typeof jwk.x !== "string" || !jwk.x) {
      throw new Error("OKP Ed25519 publicJwk requires x coordinate.");
    }
    const out: ClientAssertionJwk = {
      kty: "OKP",
      crv: "Ed25519",
      x: jwk.x,
      alg: "EdDSA",
      use: "sig",
    };
    if (typeof jwk.kid === "string" && jwk.kid.trim()) out.kid = jwk.kid.trim().slice(0, 64);
    return out;
  }
  throw new Error("publicJwk must be an EC P-256 (ES256) or OKP Ed25519 (EdDSA) key.");
}

export async function verifyJwtClientAssertion(
  token: string,
  publicJwk: ClientAssertionJwk,
  opts: {
    issuer: string;
    subject: string;
    audience: string;
    nowSeconds?: number;
    clockSkewSeconds?: number;
    maxLifetimeSeconds?: number;
  },
): Promise<{ valid: boolean; payload?: Record<string, unknown>; error?: string }> {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { valid: false, error: "Malformed JWT assertion." };
  }
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  let signature: Uint8Array<ArrayBuffer>;
  try {
    header = JSON.parse(textDecoder.decode(base64UrlDecode(parts[0]))) as Record<string, unknown>;
    payload = JSON.parse(textDecoder.decode(base64UrlDecode(parts[1]))) as Record<string, unknown>;
    signature = base64UrlDecode(parts[2]);
  } catch {
    return { valid: false, error: "Malformed JWT assertion encoding." };
  }

  let ok = false;
  try {
    if (publicJwk.kty === "EC" && publicJwk.crv === "P-256") {
      if (header.alg !== "ES256") {
        return { valid: false, error: "JWT alg must be ES256 for P-256 key." };
      }
      if (publicJwk.kid && header.kid && header.kid !== publicJwk.kid) {
        return { valid: false, error: "JWT kid mismatch." };
      }
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "EC",
          crv: "P-256",
          x: publicJwk.x,
          y: publicJwk.y,
          ext: true,
          key_ops: ["verify"],
        },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      ok = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        signature,
        textEncoder.encode(`${parts[0]}.${parts[1]}`),
      );
    } else if (publicJwk.kty === "OKP" && publicJwk.crv === "Ed25519") {
      if (header.alg !== "EdDSA") {
        return { valid: false, error: "JWT alg must be EdDSA for Ed25519 key." };
      }
      if (publicJwk.kid && header.kid && header.kid !== publicJwk.kid) {
        return { valid: false, error: "JWT kid mismatch." };
      }
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "OKP",
          crv: "Ed25519",
          x: publicJwk.x,
          ext: true,
          key_ops: ["verify"],
        },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      ok = await crypto.subtle.verify(
        { name: "Ed25519" },
        key,
        signature,
        textEncoder.encode(`${parts[0]}.${parts[1]}`),
      );
    } else {
      return { valid: false, error: "Unsupported assertion key type." };
    }
  } catch {
    return { valid: false, error: "JWT signature verification failed." };
  }

  if (!ok) {
    return { valid: false, error: "Invalid JWT signature." };
  }

  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 30;
  const maxLifetime = opts.maxLifetimeSeconds ?? 120;

  if (payload.iss !== opts.issuer) {
    return { valid: false, error: "JWT iss claim mismatch." };
  }
  if (payload.sub !== opts.subject) {
    return { valid: false, error: "JWT sub claim mismatch." };
  }
  const aud = payload.aud;
  const audMatch = aud === opts.audience || (Array.isArray(aud) && aud.includes(opts.audience));
  if (!audMatch) {
    return { valid: false, error: "JWT aud claim mismatch." };
  }
  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
    return { valid: false, error: "JWT missing numeric iat claim." };
  }
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { valid: false, error: "JWT missing numeric exp claim." };
  }
  if (payload.exp <= payload.iat) {
    return { valid: false, error: "JWT exp must be greater than iat." };
  }
  if (payload.exp - payload.iat > maxLifetime) {
    return { valid: false, error: `JWT lifetime exceeds maximum (${maxLifetime}s).` };
  }
  if (now > payload.exp + skew) {
    return { valid: false, error: "JWT assertion expired." };
  }
  if (now < payload.iat - skew) {
    return { valid: false, error: "JWT assertion issued in the future." };
  }
  if (typeof payload.nbf === "number" && Number.isFinite(payload.nbf) && now + skew < payload.nbf) {
    return { valid: false, error: "JWT assertion not yet valid." };
  }
  if (typeof payload.jti !== "string" || !JTI_RE.test(payload.jti)) {
    return { valid: false, error: "JWT missing valid jti claim." };
  }
  return { valid: true, payload };
}

function parseIpv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i] ?? "";
    if (!/^\d{1,3}$/.test(p)) return null;
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6Bytes(rawIp: string): Uint8Array | null {
  const ip = rawIp.trim().toLowerCase();
  if (!ip || !ip.includes(":")) return null;
  const zoneIdx = ip.indexOf("%");
  const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const tokens = segment.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] ?? "";
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Bytes(tok);
        if (!v4) return null;
        groups.push(((v4[0] ?? 0) << 8) | (v4[1] ?? 0));
        groups.push(((v4[2] ?? 0) << 8) | (v4[3] ?? 0));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        groups.push(Number.parseInt(tok, 16));
      }
    }
    return groups;
  };

  const left = parseGroups(halves[0] ?? "");
  if (!left) return null;
  let full: number[];
  if (halves.length === 2) {
    const right = parseGroups(halves[1] ?? "");
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    full = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    full = left;
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const g = full[i] ?? 0;
    out[i * 2] = (g >>> 8) & 0xff;
    out[i * 2 + 1] = g & 0xff;
  }
  return out;
}

function parseIpNormalized(ip: string): { version: 4 | 6; bytes: Uint8Array } | null {
  const trimmed = ip.trim().replace(/^\[|\]$/g, "");
  const v4 = parseIpv4Bytes(trimmed);
  if (v4) return { version: 4, bytes: v4 };
  const v6 = parseIpv6Bytes(trimmed);
  if (!v6) return null;
  // Unmap ::ffff:a.b.c.d to IPv4 so IPv4 CIDRs match IPv4-mapped addresses.
  const isV4Mapped =
    v6[0] === 0 &&
    v6[1] === 0 &&
    v6[2] === 0 &&
    v6[3] === 0 &&
    v6[4] === 0 &&
    v6[5] === 0 &&
    v6[6] === 0 &&
    v6[7] === 0 &&
    v6[8] === 0 &&
    v6[9] === 0 &&
    v6[10] === 0xff &&
    v6[11] === 0xff;
  if (isV4Mapped) {
    return { version: 4, bytes: v6.slice(12, 16) };
  }
  return { version: 6, bytes: v6 };
}

function parseCidr(rawCidr: string): { version: 4 | 6; bytes: Uint8Array; prefix: number } | null {
  const trimmed = rawCidr.trim();
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx < 0) {
    const parsed = parseIpNormalized(trimmed);
    if (!parsed) return null;
    return { ...parsed, prefix: parsed.version === 4 ? 32 : 128 };
  }
  const ipPart = trimmed.slice(0, slashIdx);
  const prefixPart = trimmed.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(prefixPart)) return null;
  const parsed = parseIpNormalized(ipPart);
  if (!parsed) return null;
  const maxPrefix = parsed.version === 4 ? 32 : 128;
  const prefix = Number(prefixPart);
  if (prefix < 0 || prefix > maxPrefix) return null;
  return { ...parsed, prefix };
}

export function isValidCidr(cidr: string): boolean {
  return parseCidr(cidr) !== null;
}

export function ipMatchesCidrs(ip: string, cidrs: string[]): boolean {
  const parsedIp = parseIpNormalized(ip);
  if (!parsedIp) return false;
  for (const raw of cidrs) {
    const cidr = parseCidr(raw);
    if (!cidr || cidr.version !== parsedIp.version) continue;
    const fullBytes = Math.floor(cidr.prefix / 8);
    const remBits = cidr.prefix % 8;
    let match = true;
    for (let i = 0; i < fullBytes; i++) {
      if ((parsedIp.bytes[i] ?? 0) !== (cidr.bytes[i] ?? 0)) {
        match = false;
        break;
      }
    }
    if (match && remBits > 0) {
      const mask = (0xff << (8 - remBits)) & 0xff;
      if (((parsedIp.bytes[fullBytes] ?? 0) & mask) !== ((cidr.bytes[fullBytes] ?? 0) & mask)) {
        match = false;
      }
    }
    if (match) return true;
  }
  return false;
}

export async function verifyPkceS256(
  codeVerifier: string,
  codeChallenge: string,
): Promise<boolean> {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier)) {
    return false;
  }
  const computed = await sha256Base64Url(codeVerifier);
  return constantTimeEqual(computed, codeChallenge);
}

export function normalizeRecoveryCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function generateRecoveryCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const buf = new Uint8Array(12);
    crypto.getRandomValues(buf);
    let chars = "";
    for (let j = 0; j < 12; j++) {
      chars += RECOVERY_ALPHABET[(buf[j] ?? 0) & 31] ?? "A";
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`);
  }
  return codes;
}

export function generateOneTimeCode(): string {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  let chars = "";
  for (let j = 0; j < 12; j++) {
    chars += RECOVERY_ALPHABET[(buf[j] ?? 0) & 31] ?? "A";
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
}

export function normalizeOneTimeCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

export function isValidNormalizedOneTimeCode(norm: string): boolean {
  return /^[A-HJ-NP-Z2-9]{12}$/.test(norm);
}

/**
 * Parse HTTP Basic authentication header for OAuth2 token endpoint with
 * RFC 6749 section 2.3.1 application/x-www-form-urlencoded decoding.
 */
export function parseBasicAuth(
  authorizationHeader: string | null | undefined,
): { clientId: string; clientSecret: string } | null {
  if (!authorizationHeader) return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(authorizationHeader);
  if (!match || !match[1]) return null;
  let decoded: string;
  try {
    decoded = textDecoder.decode(base64UrlDecode(match[1]));
  } catch {
    return null;
  }
  const colonIdx = decoded.indexOf(":");
  if (colonIdx < 0) return null;
  const rawId = decoded.slice(0, colonIdx);
  const rawSecret = decoded.slice(colonIdx + 1);
  try {
    const clientId = decodeURIComponent(rawId.replace(/\+/g, "%20"));
    const clientSecret = decodeURIComponent(rawSecret.replace(/\+/g, "%20"));
    if (!clientId) return null;
    return { clientId, clientSecret };
  } catch {
    return null;
  }
}

export function safeInternalRedirect(target: string | null | undefined): string {
  if (!target) return "/account";
  const trimmed = target.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    return "/account";
  }
  try {
    const parsed = new URL(trimmed, "https://auth.example.org");
    if (parsed.origin !== "https://auth.example.org") return "/account";
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return "/account";
  }
}

export function serializeCookie(
  name: string,
  value: string,
  options: {
    maxAge?: number;
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: "Lax" | "Strict" | "None";
    path?: string;
  } = {},
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${options.path ?? "/"}`);
  if (options.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  if (options.httpOnly !== false) parts.push("HttpOnly");
  if (options.secure !== false) parts.push("Secure");
  parts.push(`SameSite=${options.sameSite ?? "Lax"}`);
  return parts.join("; ");
}

export function parseCookies(cookieHeader: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}
