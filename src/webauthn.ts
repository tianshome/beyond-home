import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { base64UrlDecode, base64UrlEncode } from "./crypto.ts";
import type { WebAuthnCredentialRow } from "./types.ts";
import { parseJsonStringArray } from "./db.ts";

export type CredentialKind = "passkey" | "u2f";

export function parseTransports(
  transportsJson: string,
): AuthenticatorTransport[] | undefined {
  const arr = parseJsonStringArray(transportsJson);
  const allowed = new Set<AuthenticatorTransport>([
    "usb",
    "nfc",
    "ble",
    "hybrid",
    "internal",
  ]);
  const filtered = arr.filter((t): t is AuthenticatorTransport =>
    allowed.has(t as AuthenticatorTransport),
  );
  return filtered.length > 0 ? filtered : undefined;
}

export async function createPasskeyAuthOptions(rpId: string) {
  return generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: [],
    userVerification: "preferred",
    timeout: 60_000,
  });
}

export async function createU2fAuthOptions(
  rpId: string,
  credentials: WebAuthnCredentialRow[],
) {
  return generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: credentials.map((cred) => ({
      id: cred.id,
      transports: parseTransports(cred.transports_json),
    })),
    userVerification: "discouraged",
    timeout: 60_000,
  });
}

export async function createCredentialRegistrationOptions(opts: {
  rpName: string;
  rpId: string;
  userId: string;
  userName: string;
  userDisplayName: string;
  kind: CredentialKind;
  existingCredentials: WebAuthnCredentialRow[];
}) {
  const userIdBytes = new TextEncoder().encode(opts.userId);
  const excludeCredentials = opts.existingCredentials.map((cred) => ({
    id: cred.id,
    transports: parseTransports(cred.transports_json),
  }));

  if (opts.kind === "u2f") {
    return generateRegistrationOptions({
      rpName: opts.rpName,
      rpID: opts.rpId,
      userID: userIdBytes,
      userName: opts.userName,
      userDisplayName: opts.userDisplayName,
      attestationType: "none",
      excludeCredentials,
      authenticatorSelection: {
        authenticatorAttachment: "cross-platform",
        residentKey: "discouraged",
        userVerification: "discouraged",
      },
      timeout: 60_000,
    });
  }

  return generateRegistrationOptions({
    rpName: opts.rpName,
    rpID: opts.rpId,
    userID: userIdBytes,
    userName: opts.userName,
    userDisplayName: opts.userDisplayName,
    attestationType: "none",
    excludeCredentials,
    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "preferred",
    },
    timeout: 60_000,
  });
}

export async function verifyWebAuthnRegistration(opts: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  kind: CredentialKind;
}) {
  const verification = await verifyRegistrationResponse({
    response: opts.response,
    expectedChallenge: opts.expectedChallenge,
    expectedOrigin: opts.expectedOrigin,
    expectedRPID: opts.expectedRpId,
    requireUserPresence: true,
    requireUserVerification: opts.kind === "passkey" ? false : false,
  });
  if (!verification.verified || !verification.registrationInfo) {
    return { verified: false as const };
  }
  const { credential, credentialDeviceType, credentialBackedUp, userVerified } =
    verification.registrationInfo;
  return {
    verified: true as const,
    credentialId: credential.id,
    publicKeyBase64Url: base64UrlEncode(credential.publicKey),
    counter: credential.counter,
    transports: credential.transports ?? opts.response.response.transports ?? [],
    deviceType: credentialDeviceType,
    backedUp: credentialBackedUp,
    userVerified,
  };
}

export async function verifyWebAuthnAssertion(opts: {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  storedCredential: WebAuthnCredentialRow;
  requireUserVerification: boolean;
}) {
  const transports = parseTransports(opts.storedCredential.transports_json);
  const publicKey = base64UrlDecode(opts.storedCredential.public_key);
  const verification = await verifyAuthenticationResponse({
    response: opts.response,
    expectedChallenge: opts.expectedChallenge,
    expectedOrigin: opts.expectedOrigin,
    expectedRPID: opts.expectedRpId,
    requireUserVerification: opts.requireUserVerification,
    credential: {
      id: opts.storedCredential.id,
      publicKey,
      counter: opts.storedCredential.counter,
      transports,
    },
  });
  if (!verification.verified) {
    return { verified: false as const };
  }
  return {
    verified: true as const,
    newCounter: verification.authenticationInfo.newCounter,
    userVerified: verification.authenticationInfo.userVerified,
    deviceType: verification.authenticationInfo.credentialDeviceType,
    backedUp: verification.authenticationInfo.credentialBackedUp,
  };
}
