import { constantTimeEqual } from "./crypto.ts";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? "";
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? "";
  }
  return output;
}

export function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.toUpperCase().replace(/[\s\-=]+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i] ?? "";
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buf = new ArrayBuffer(out.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < out.length; i++) {
    bytes[i] = out[i] ?? 0;
  }
  return bytes;
}

export function generateTotpSecret(byteLength = 20): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(byteLength);
  const bytes = new Uint8Array(buf);
  crypto.getRandomValues(bytes);
  return bytes;
}

export async function computeHotp(
  secretBytes: Uint8Array,
  counter: number | bigint,
  digits = 6,
  hashAlgorithm: "SHA-1" | "SHA-256" | "SHA-512" = "SHA-1",
): Promise<string> {
  const counterBig = typeof counter === "bigint" ? counter : BigInt(counter);
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setBigUint64(0, counterBig, false);

  const keyCopy = new Uint8Array(new ArrayBuffer(secretBytes.byteLength));
  keyCopy.set(secretBytes);
  const key = await crypto.subtle.importKey(
    "raw",
    keyCopy,
    { name: "HMAC", hash: hashAlgorithm },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBuf));
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const binary =
    (((mac[offset] ?? 0) & 0x7f) << 24) |
    (((mac[offset + 1] ?? 0) & 0xff) << 16) |
    (((mac[offset + 2] ?? 0) & 0xff) << 8) |
    ((mac[offset + 3] ?? 0) & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export function getTotpStep(timestampMs = Date.now(), stepSeconds = 30): number {
  return Math.floor(timestampMs / 1000 / stepSeconds);
}

export async function computeTotp(
  secretBytes: Uint8Array,
  timestampMs = Date.now(),
  stepSeconds = 30,
  digits = 6,
  hashAlgorithm: "SHA-1" | "SHA-256" | "SHA-512" = "SHA-1",
): Promise<string> {
  return computeHotp(secretBytes, getTotpStep(timestampMs, stepSeconds), digits, hashAlgorithm);
}

export async function verifyTotpCode(
  secretBytes: Uint8Array,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
  stepSeconds = 30,
  digits = 6,
): Promise<{ valid: boolean; matchedStep: number | null }> {
  const normalized = code.replace(/\s+/g, "");
  if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
    return { valid: false, matchedStep: null };
  }
  const currentStep = getTotpStep(timestampMs, stepSeconds);
  let matchedStep: number | null = null;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = await computeHotp(secretBytes, candidateStep, digits, "SHA-1");
    if (await constantTimeEqual(normalized, expected)) {
      matchedStep = candidateStep;
    }
  }
  return { valid: matchedStep !== null, matchedStep };
}

export function buildOtpauthUri(opts: {
  issuer: string;
  accountName: string;
  secretBase32: string;
  digits?: number;
  period?: number;
  algorithm?: "SHA1" | "SHA256" | "SHA512";
}): string {
  const digits = opts.digits ?? 6;
  const period = opts.period ?? 30;
  const algorithm = opts.algorithm ?? "SHA1";
  const label = `${encodeURIComponent(opts.issuer)}:${encodeURIComponent(opts.accountName)}`;
  const params = new URLSearchParams({
    secret: opts.secretBase32,
    issuer: opts.issuer,
    algorithm,
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${params.toString().replace(/\+/g, "%20")}`;
}
