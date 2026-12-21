import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createCredentialRegistrationOptions,
  createPasskeyAuthOptions,
  createU2fAuthOptions,
} from "../src/webauthn.ts";
import {
  renderEnrollPage,
  renderErrorPage,
  renderHomePage,
  renderLoginPage,
  renderLogoutPage,
  renderQrSvg,
  renderResetPasswordPage,
  renderSshApprovePage,
  renderSshLinkPage,
} from "../src/ui.ts";
import type { WebAuthnCredentialRow } from "../src/types.ts";

describe("WebAuthn Passkey vs FIDO U2F options", () => {
  const sampleCred: WebAuthnCredentialRow = {
    id: "Y3JlZC1pZC0x",
    user_id: "user-1",
    kind: "u2f",
    name: "YubiKey 5",
    public_key: "cHViLWtleQ",
    counter: 3,
    transports_json: JSON.stringify(["usb", "nfc"]),
    device_type: "singleDevice",
    backed_up: 0,
    created_at: "2026-12-19T00:00:00Z",
    last_used_at: null,
  };

  it("generates discoverable passkey auth options", async () => {
    const opts = await createPasskeyAuthOptions("auth.example.org");
    assert.equal(opts.rpId, "auth.example.org");
    assert.equal(opts.userVerification, "preferred");
    assert.deepEqual(opts.allowCredentials, []);
  });

  it("generates FIDO U2F auth options with allowCredentials and discouraged UV", async () => {
    const opts = await createU2fAuthOptions("auth.example.org", [sampleCred]);
    assert.equal(opts.rpId, "auth.example.org");
    assert.equal(opts.userVerification, "discouraged");
    assert.deepEqual(opts.allowCredentials, [
      { id: sampleCred.id, type: "public-key", transports: ["usb", "nfc"] },
    ]);
  });

  it("generates distinct registration options for passkey vs u2f", async () => {
    const passkeyOpts = await createCredentialRegistrationOptions({
      rpName: "j7n Zero-Trust SSO",
      rpId: "auth.example.org",
      userId: "user-1",
      userName: "admin@j7n.moe",
      userDisplayName: "Jacob",
      kind: "passkey",
      existingCredentials: [sampleCred],
    });
    assert.equal(passkeyOpts.attestation, "none");
    assert.equal(passkeyOpts.authenticatorSelection?.residentKey, "preferred");
    assert.equal(passkeyOpts.authenticatorSelection?.userVerification, "preferred");
    assert.equal(passkeyOpts.excludeCredentials?.length, 1);

    const u2fOpts = await createCredentialRegistrationOptions({
      rpName: "j7n Zero-Trust SSO",
      rpId: "auth.example.org",
      userId: "user-1",
      userName: "admin@j7n.moe",
      userDisplayName: "Jacob",
      kind: "u2f",
      existingCredentials: [sampleCred],
    });
    assert.equal(u2fOpts.attestation, "none");
    assert.equal(u2fOpts.authenticatorSelection?.authenticatorAttachment, "cross-platform");
    assert.equal(u2fOpts.authenticatorSelection?.residentKey, "discouraged");
    assert.equal(u2fOpts.authenticatorSelection?.userVerification, "discouraged");
    assert.equal(u2fOpts.excludeCredentials?.length, 1);
  });
});

describe("QR and UI escaping / CSP invariants", () => {
  it("renders valid QR SVG for otpauth URI", () => {
    const uri =
      "otpauth://totp/j7n%20Zero-Trust%20SSO:admin%40j7n.moe?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=j7n%20Zero-Trust%20SSO&algorithm=SHA1&digits=6&period=30";
    const svg = renderQrSvg(uri);
    assert.ok(svg.startsWith("<svg "));
    assert.ok(svg.includes('role="img"'));
    assert.ok(!svg.includes("JBSWY3DPEHPK3PXP"), "secret must not leak in SVG text/label");
    assert.ok(svg.includes("</svg>"));
  });

  it("escapes dynamic HTML and avoids inline scripts/styles/handlers", () => {
    const xss = `<script>alert(1)</script>" onmouseover="alert(2)`;
    const pages = [
      renderLoginPage({
        authorizeQuery: `client_id=${xss}`,
        clientName: xss,
        csrfToken: "csrf-123",
        rpId: "auth.example.org",
        error: xss,
      }),
      renderEnrollPage({
        userEmail: `${xss}@j7n.moe`,
        displayName: xss,
        groups: [xss],
        csrfToken: "csrf-123",
        rpId: "auth.example.org",
        hasPassword: true,
        hasTotp: false,
        credentials: [
          {
            id: "id-1",
            kind: "passkey",
            name: xss,
            createdAt: "2026-12-19T00:00:00Z",
          },
        ],
        isTrustedPortal: true,
        currentSessionId: "sess-1",
        issuerUrl: "https://auth.example.org",
        userGroupOptions: [{ id: "grp-1", name: xss }],
        ownedSshAgents: [
          {
            id: "abcdefgh23456789",
            tokenPrefix: "bha_123456",
            hostname: xss,
            name: xss,
            allowedUsers: ["root", "ubuntu"],
            allowedGroupId: "grp-1",
            allowedGroupName: xss,
            ownerEmail: `${xss}@example.org`,
            ownerDisplayName: xss,
            ownerStillInGroup: true,
            lastSeenAt: "2026-12-19T00:00:00Z",
            lastSeenIp: "198.51.100.1",
            createdAt: "2026-12-19T00:00:00Z",
          },
        ],
        sharedSshAgents: [
          {
            id: "jklmnpqr23456789",
            tokenPrefix: "bha_abcdef",
            hostname: xss,
            name: xss,
            allowedUsers: ["ubuntu"],
            allowedGroupId: "grp-1",
            allowedGroupName: xss,
            ownerEmail: `${xss}@example.org`,
            ownerDisplayName: xss,
            ownerStillInGroup: true,
            lastSeenAt: null,
            lastSeenIp: null,
            createdAt: "2026-12-19T00:00:00Z",
          },
        ],
        oneTimeCodes: [
          {
            id: "otc-1",
            codePrefix: "ABCD",
            label: xss,
            status: "active_session",
            codeTtlSeconds: 300,
            sessionTtlSeconds: 3600,
            expiresAt: 1800000000,
            usedAt: "2026-12-19T00:00:00Z",
            usedByIp: "203.0.113.1",
            revokedAt: null,
            activeSessionExpiresAt: 1800003600,
            createdAt: "2026-12-19T00:00:00Z",
          },
        ],
        activeSessions: [
          {
            id: "sess-1",
            isCurrent: true,
            isUntrusted: false,
            amr: ["hwk", "user"],
            ipAddress: "203.0.113.2",
            userAgent: xss,
            createdAt: "2026-12-19T00:00:00Z",
            expiresAt: 1800003600,
          },
          {
            id: "sess-2",
            isCurrent: false,
            isUntrusted: true,
            amr: ["otc"],
            ipAddress: "203.0.113.3",
            userAgent: xss,
            createdAt: "2026-12-19T00:01:00Z",
            expiresAt: 1800003600,
          },
        ],
      }),
      renderHomePage({
        user: { email: "a@j7n.moe", displayName: xss, groups: [xss] },
        csrfToken: "csrf-123",
      }),
      renderHomePage({
        user: {
          email: "a@j7n.moe",
          displayName: xss,
          groups: [xss],
          isUntrusted: true,
          expiresAt: 1800003600,
        },
        csrfToken: "csrf-123",
      }),
      renderLogoutPage({
        user: {
          email: "a@j7n.moe",
          displayName: xss,
          isUntrusted: true,
          expiresAt: 1800003600,
        },
        csrfToken: "csrf-123",
        accessLogoutUrl: "https://access.example.test/cdn-cgi/access/logout",
      }),
      renderLogoutPage({ user: null, csrfToken: "csrf-123" }),
      renderSshApprovePage({
        userEmail: `${xss}@j7n.moe`,
        displayName: xss,
        groups: [xss],
        csrfToken: "csrf-123",
        userCode: "BCDF-GHJK",
        routerName: xss,
        targetUser: "root",
        sshClientIp: xss,
        browserIp: "203.0.113.1",
        agentOwnerEmail: `${xss}@example.org`,
        accessGrantLabel: xss,
      }),
      renderSshLinkPage({
        userEmail: `${xss}@example.org`,
        displayName: xss,
        groups: [xss],
        groupOptions: [{ id: "grp-1", name: xss }],
        csrfToken: "csrf-123",
        userCode: "BCDF-GHJK",
        routerName: xss,
        allowedUsersCsv: "root,ubuntu",
        agentIp: xss,
        browserIp: "203.0.113.1",
      }),
      renderErrorPage({ status: 400, title: xss, message: xss }),
      renderResetPasswordPage({
        userEmail: `${xss}@example.org`,
        displayName: xss,
        csrfToken: "csrf-123",
        rpId: "auth.example.org",
        expiresAt: 1800003600,
        error: xss,
      }),
    ];

    assert.ok(pages[0]?.includes('id="tab-otc"'));
    assert.ok(pages[0]?.includes('href="/logout"'));
    assert.ok(pages[1]?.includes('id="form-otc-create"'));
    assert.ok(pages[1]?.includes('id="ssh-agents-list"'));
    assert.ok(pages[1]?.includes('id="shared-ssh-agents-list"'));
    assert.ok(pages[1]?.includes('id="sessions-list"'));
    assert.ok(pages[3]?.includes("Temporary Session (Untrusted Device)"));
    assert.ok(!pages[3]?.includes('href="/account"'));
    assert.ok(pages[4]?.includes('id="btn-logout-access"'));
    assert.ok(pages[4]?.includes('id="btn-logout"'));
    assert.ok(pages[7]?.includes('id="form-ssh-link"'));
    assert.ok(pages[7]?.includes('id="ssh-link-group"'));
    assert.ok(pages[9]?.includes('id="form-reset-password"'));

    for (const html of pages) {
      assert.ok(!html.includes("<script>alert(1)</script>"));
      assert.ok(!html.includes('" onmouseover="alert(2)'));
      const tags = html.match(/<[a-z][^>]*>/gi) ?? [];
      for (const tag of tags) {
        const tagWithoutAttrValues = tag.replace(/="[^"]*"/g, '=""');
        assert.ok(!/\son[a-z]+\s*=/i.test(tagWithoutAttrValues), `must not contain inline event handler in ${tag}`);
        assert.ok(!/\sstyle\s*=/i.test(tagWithoutAttrValues), `must not contain inline style in ${tag}`);
        if (/^<script\b/i.test(tag)) {
          assert.ok(tag.includes('src="/static/auth.js"'), `unexpected script tag: ${tag}`);
        }
      }
    }
  });
});
