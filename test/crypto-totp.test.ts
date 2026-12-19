import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  base64UrlDecode,
  base64UrlEncode,
  constantTimeEqual,
  decryptSecret,
  encryptSecret,
  generateRecoveryCodes,
  hashPassword,
  normalizePublicJwk,
  normalizeRecoveryCode,
  parseBasicAuth,
  randomToken,
  signJwtEs256,
  verifyJwtEs256,
  verifyPassword,
  verifyPkceS256,
  sha256Base64Url,
  type EcJwk,
} from "../src/crypto.ts";
import {
  base32Decode,
  base32Encode,
  buildOtpauthUri,
  computeHotp,
  computeTotp,
  verifyTotpCode,
} from "../src/totp.ts";

describe("crypto helpers", () => {
  it("round-trips base64url with and without padding", () => {
    const sample = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const encoded = base64UrlEncode(sample);
    assert.ok(!encoded.includes("="));
    assert.ok(!encoded.includes("+"));
    assert.ok(!encoded.includes("/"));
    assert.deepEqual(Array.from(base64UrlDecode(encoded)), Array.from(sample));
    assert.deepEqual(Array.from(base64UrlDecode(encoded + "==")), Array.from(sample));
  });

  it("compares strings in constant time", async () => {
    assert.equal(await constantTimeEqual("abc123", "abc123"), true);
    assert.equal(await constantTimeEqual("abc123", "abc124"), false);
    assert.equal(await constantTimeEqual("short", "much-longer-value"), false);
  });

  it("hashes and verifies passwords with PBKDF2-SHA512 100k iterations", async () => {
    const h1 = await hashPassword("correct-horse-battery-staple");
    const h2 = await hashPassword("correct-horse-battery-staple");
    assert.match(h1, /^pbkdf2-sha512\$100000\$/);
    assert.notEqual(h1, h2, "random salt must make hashes unique");
    assert.equal(await verifyPassword("correct-horse-battery-staple", h1), true);
    assert.equal(await verifyPassword("wrong-password", h1), false);
    assert.equal(await verifyPassword("correct-horse-battery-staple", "bad$format"), false);
  });

  it("encrypts and decrypts secrets with AES-256-GCM", async () => {
    const key = randomToken(32);
    const otherKey = randomToken(32);
    const plaintext = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const enc1 = await encryptSecret(plaintext, key);
    const enc2 = await encryptSecret(plaintext, key);
    assert.match(enc1, /^v1:/);
    assert.notEqual(enc1, enc2, "random IV must make ciphertexts unique");
    assert.equal(await decryptSecret(enc1, key), plaintext);
    await assert.rejects(() => decryptSecret(enc1, otherKey));
    await assert.rejects(() => decryptSecret(enc1.slice(0, -2) + "AA", key));
    await assert.rejects(() => encryptSecret(plaintext, randomToken(16)));
  });

  it("signs and verifies ES256 JWTs and normalizes public JWKs", async () => {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const privJwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as EcJwk;
    const pubJwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as EcJwk;
    privJwk.kid = "test-kid-1";
    pubJwk.kid = "test-kid-1";

    const normalized = normalizePublicJwk(pubJwk);
    assert.equal(normalized.kty, "EC");
    assert.equal(normalized.crv, "P-256");
    assert.equal(normalized.alg, "ES256");
    assert.equal(normalized.use, "sig");
    assert.equal(normalized.kid, "test-kid-1");
    assert.equal(normalized.d, undefined);

    const now = Math.floor(Date.now() / 1000);
    const token = await signJwtEs256(
      {
        iss: "https://auth.example.org",
        sub: "user-1",
        aud: "cloudflare-access-tianshome",
        iat: now,
        exp: now + 3600,
        groups: ["admins", "j7n-access"],
      },
      privJwk,
    );
    const ok = await verifyJwtEs256(token, normalized, {
      issuer: "https://auth.example.org",
      audience: "cloudflare-access-tianshome",
      nowSeconds: now,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.header?.alg, "ES256");
    assert.equal(ok.header?.kid, "test-kid-1");
    assert.deepEqual(ok.payload?.groups, ["admins", "j7n-access"]);

    const expired = await verifyJwtEs256(token, normalized, { nowSeconds: now + 4000 });
    assert.equal(expired.valid, false);
    const wrongAud = await verifyJwtEs256(token, normalized, { audience: "other", nowSeconds: now });
    assert.equal(wrongAud.valid, false);

    const parts = token.split(".");
    const tamperedPayload = base64UrlEncode(
      new TextEncoder().encode(JSON.stringify({ sub: "admin", exp: now + 9999 })),
    );
    const tampered = await verifyJwtEs256(`${parts[0]}.${tamperedPayload}.${parts[2]}`, normalized);
    assert.equal(tampered.valid, false);

    const noneHeader = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "none" })));
    assert.equal((await verifyJwtEs256(`${noneHeader}.${parts[1]}.`, normalized)).valid, false);
  });

  it("validates PKCE S256 strictly", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await sha256Base64Url(verifier);
    assert.equal(await verifyPkceS256(verifier, challenge), true);
    assert.equal(await verifyPkceS256(verifier + "x", challenge), false);
    assert.equal(await verifyPkceS256("too-short", await sha256Base64Url("too-short")), false);
    assert.equal(
      await verifyPkceS256("bad chars !@#$%^&*()".repeat(3), challenge),
      false,
    );
  });

  it("parses Basic auth with RFC 6749 §2.3.1 URL decoding", () => {
    const encoded = btoa("my%2Bclient+id:s%3Aecret%2F+val=1");
    const parsed = parseBasicAuth(`Basic ${encoded}`);
    assert.deepEqual(parsed, { clientId: "my+client id", clientSecret: "s:ecret/ val=1" });
    assert.equal(parseBasicAuth("Bearer token"), null);
    assert.equal(parseBasicAuth("Basic !!!"), null);
  });

  it("generates unambiguous unique recovery codes", () => {
    const codes = generateRecoveryCodes(8);
    assert.equal(codes.length, 8);
    assert.equal(new Set(codes).size, 8);
    for (const c of codes) {
      assert.match(c, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      assert.equal(normalizeRecoveryCode(c.toLowerCase()).length, 12);
    }
  });
});

describe("RFC 6238 TOTP", () => {
  const rfcSeed = new TextEncoder().encode("12345678901234567890");

  it("matches official RFC 6238 Appendix B SHA-1 test vectors", async () => {
    const vectors: Array<[number, string]> = [
      [59, "94287082"],
      [1111111109, "07081804"],
      [1111111111, "14050471"],
      [1234567890, "89005924"],
      [2000000000, "69279037"],
      [20000000000, "65353130"],
    ];
    for (const [sec, expected] of vectors) {
      const got = await computeTotp(rfcSeed, sec * 1000, 30, 8, "SHA-1");
      assert.equal(got, expected, `mismatch at T=${sec}`);
    }
  });

  it("round-trips Base32 and builds otpauth URIs", () => {
    const encoded = base32Encode(rfcSeed);
    assert.equal(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert.deepEqual(Array.from(base32Decode("gezd-gnbv gy3tqojq==")), Array.from(rfcSeed.slice(0, 10)));
    const uri = buildOtpauthUri({
      issuer: "j7n Zero-Trust SSO",
      accountName: "admin@j7n.moe",
      secretBase32: encoded,
    });
    assert.ok(uri.startsWith("otpauth://totp/j7n%20Zero-Trust%20SSO:admin%40j7n.moe?"));
    assert.ok(uri.includes(`secret=${encoded}`));
    assert.ok(uri.includes("issuer=j7n%20Zero-Trust%20SSO"));
    assert.ok(uri.includes("digits=6"));
    assert.ok(uri.includes("period=30"));
  });

  it("accepts ±1 step window and rejects ±2 steps", async () => {
    const baseMs = 1_700_000_010_000;
    const step = Math.floor(baseMs / 1000 / 30);
    const prevCode = await computeHotp(rfcSeed, step - 1, 6, "SHA-1");
    const currCode = await computeHotp(rfcSeed, step, 6, "SHA-1");
    const nextCode = await computeHotp(rfcSeed, step + 1, 6, "SHA-1");
    const oldCode = await computeHotp(rfcSeed, step - 2, 6, "SHA-1");

    assert.deepEqual(await verifyTotpCode(rfcSeed, prevCode, baseMs, 1), {
      valid: true,
      matchedStep: step - 1,
    });
    assert.deepEqual(await verifyTotpCode(rfcSeed, currCode, baseMs, 1), {
      valid: true,
      matchedStep: step,
    });
    assert.deepEqual(await verifyTotpCode(rfcSeed, nextCode, baseMs, 1), {
      valid: true,
      matchedStep: step + 1,
    });
    assert.deepEqual(await verifyTotpCode(rfcSeed, oldCode, baseMs, 1), {
      valid: false,
      matchedStep: null,
    });
  });
});
