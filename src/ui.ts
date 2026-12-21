/**
 * Zero-dependency server-rendered UI, stylesheet, and client script for the
 * j7n Zero-Trust SSO Identity Provider.
 *
 * Strictly CSP-compliant:
 * - Zero inline <script> tags, zero inline style="" attributes, zero on*= handlers.
 * - All dynamic values are HTML-escaped via escapeHtml().
 * - Page configuration is passed via data-* attributes on #app-root.
 */

import { renderQrSvg } from "./qr.ts";

export { renderQrSvg } from "./qr.ts";

export interface CredentialSummary {
  id: string;
  kind: "passkey" | "u2f";
  name: string;
  createdAt: string;
  lastUsedAt?: string | null;
}

export interface LoginPageProps {
  authorizeQuery: string;
  clientName?: string;
  csrfToken: string;
  rpId: string;
  error?: string;
  returnTo?: string;
}

export interface DevicePageProps {
  userEmail: string;
  displayName: string;
  groups: string[];
  csrfToken: string;
  userCode?: string;
  clientName?: string;
  scope?: string;
  error?: string;
  decision?: "approved" | "denied";
}

export interface GroupSummary {
  id: string;
  name: string;
}

export interface SshAgentSummary {
  id: string;
  tokenPrefix: string;
  hostname: string;
  name: string;
  allowedUsers: string[];
  allowedGroupId: string | null;
  allowedGroupName: string | null;
  allowGroupRoot?: boolean;
  ownerEmail: string;
  ownerDisplayName: string;
  ownerStillInGroup: boolean;
  lastSeenAt: string | null;
  lastSeenIp: string | null;
  createdAt: string;
}

export interface SshApprovePageProps {
  userEmail: string;
  displayName: string;
  groups: string[];
  csrfToken: string;
  userCode?: string;
  routerName?: string;
  targetUser?: string;
  sshClientIp?: string;
  agentIp?: string;
  browserIp?: string;
  isLegacySharedToken?: boolean;
  expiresAt?: number;
  agentOwnerEmail?: string;
  accessGrantLabel?: string;
  canDecide?: boolean;
  error?: string;
  decision?: "approved" | "denied";
}

export interface SshLinkPageProps {
  userEmail: string;
  displayName: string;
  groups: string[];
  groupOptions: GroupSummary[];
  csrfToken: string;
  userCode?: string;
  routerName?: string;
  allowedUsersCsv?: string;
  agentIp?: string;
  browserIp?: string;
  expiresAt?: number;
  error?: string;
  decision?: "approved" | "denied";
}

export interface OtcSummary {
  id: string;
  codePrefix: string;
  label: string;
  status: "pending" | "active_session" | "used" | "expired" | "revoked";
  codeTtlSeconds: number;
  sessionTtlSeconds: number;
  expiresAt: number;
  usedAt: string | null;
  usedByIp: string | null;
  revokedAt: string | null;
  activeSessionExpiresAt: number | null;
  createdAt: string;
}

export interface ActiveSessionSummary {
  id: string;
  isCurrent: boolean;
  isUntrusted: boolean;
  amr: string[];
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: string;
  expiresAt: number;
}

export interface EnrollPageProps {
  userEmail: string;
  displayName: string;
  groups: string[];
  csrfToken: string;
  rpId: string;
  inviteToken?: string;
  hasPassword: boolean;
  hasTotp: boolean;
  totpSetup?: { secretBase32: string; otpauthUri: string; qrSvg: string };
  recoveryCodesOnce?: string[];
  credentials: CredentialSummary[];
  isTrustedPortal?: boolean;
  currentSessionId?: string;
  oneTimeCodes?: OtcSummary[];
  activeSessions?: ActiveSessionSummary[];
  issuerUrl?: string;
  userGroupOptions?: GroupSummary[];
  ownedSshAgents?: SshAgentSummary[];
  sharedSshAgents?: SshAgentSummary[];
  accessLogoutUrl?: string;
  flashMessage?: string;
  error?: string;
}

export interface HomePageProps {
  user?: {
    email: string;
    displayName: string;
    groups: string[];
    isUntrusted?: boolean;
    expiresAt?: number;
  } | null;
  csrfToken?: string;
  accessLogoutUrl?: string;
}

export interface LogoutPageProps {
  user?: {
    email: string;
    displayName: string;
    isUntrusted?: boolean;
    expiresAt?: number;
  } | null;
  csrfToken: string;
  accessLogoutUrl?: string;
}

export interface ResetPasswordPageProps {
  userEmail: string;
  displayName: string;
  csrfToken: string;
  rpId: string;
  expiresAt?: number;
  error?: string;
}

const BRAND_MARK_SVG =
  `<svg class="brand-mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28" aria-hidden="true">` +
  `<rect width="28" height="28" rx="8" fill="currentColor" fill-opacity="0.12"/>` +
  `<path d="M14 5.5 21 8.5v5.1c0 4.4-2.9 7.8-7 8.9-4.1-1.1-7-4.5-7-8.9V8.5l7-3z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>` +
  `<path d="M11.2 14.1 13.1 16l3.9-4.1" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>` +
  `</svg>`;

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sanitizeOtpauthHref(uri: string): string {
  const trimmed = uri.trim();
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    return escapeHtml(trimmed);
  }
  return "#";
}

function sanitizeTrustedQrSvg(svg: string, fallbackOtpauthUri?: string): string {
  const trimmed = svg.trim();
  const looksLikeSvg = /^<svg\s+[^>]*xmlns="http:\/\/www\.w3\.org\/2000\/svg"/i.test(trimmed);
  const hasDangerous = /<script|<foreignObject|javascript:|\bon[a-z]+\s*=|style\s*=/i.test(trimmed);
  if (looksLikeSvg && !hasDangerous && trimmed.endsWith("</svg>")) {
    return trimmed;
  }
  if (fallbackOtpauthUri && fallbackOtpauthUri.startsWith("otpauth://")) {
    try {
      return renderQrSvg(fallbackOtpauthUri);
    } catch {
      return "";
    }
  }
  return "";
}

function formatDateLabel(raw: string | null | undefined): string {
  if (!raw) return "Never";
  return raw;
}

function renderDocument(opts: {
  title: string;
  bodyClass?: string;
  rootAttrs: Record<string, string | undefined>;
  content: string;
  includeScript?: boolean;
}): string {
  const attrs = Object.entries(opts.rootAttrs)
    .filter((entry): entry is [string, string] => typeof entry[1] === "string")
    .map(([k, v]) => `${k}="${escapeHtml(v)}"`)
    .join(" ");

  const bodyCls = opts.bodyClass ? ` class="${escapeHtml(opts.bodyClass)}"` : "";
  const scriptTag = opts.includeScript === false ? "" : `<script src="/static/auth.js" defer></script>`;

  return (
    `<!DOCTYPE html>` +
    `<html lang="en">` +
    `<head>` +
    `<meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<meta name="color-scheme" content="light dark">` +
    `<title>${escapeHtml(opts.title)}</title>` +
    `<link rel="stylesheet" href="/static/auth.css">` +
    `${scriptTag}` +
    `</head>` +
    `<body${bodyCls}>` +
    `<div id="app-root" class="app-shell" ${attrs}>` +
    opts.content +
    `</div>` +
    `</body>` +
    `</html>`
  );
}

function renderGroupBadges(groups: ReadonlyArray<string>): string {
  if (!groups.length) {
    return `<span class="badge badge-muted">No groups</span>`;
  }
  return groups.map((g) => `<span class="badge badge-group">${escapeHtml(g)}</span>`).join("");
}

function renderCredentialItem(cred: CredentialSummary): string {
  const kindLabel = cred.kind === "passkey" ? "Passkey" : "Security Key (U2F)";
  const badgeClass = cred.kind === "passkey" ? "badge-accent" : "badge-neutral";
  const lastUsed = formatDateLabel(cred.lastUsedAt);
  return (
    `<li class="cred-item" data-credential-id="${escapeHtml(cred.id)}">` +
    `<div class="cred-meta">` +
    `<div class="cred-title-row">` +
    `<span class="cred-name">${escapeHtml(cred.name)}</span>` +
    `<span class="badge ${badgeClass}">${kindLabel}</span>` +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>Added: ${escapeHtml(cred.createdAt)}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Last used: ${escapeHtml(lastUsed)}</span>` +
    `</div>` +
    `</div>` +
    `<div class="cred-actions">` +
    `<button type="button" class="btn btn-danger-ghost btn-sm" data-action="revoke-cred" data-credential-id="${escapeHtml(cred.id)}">Revoke</button>` +
    `<button type="button" class="btn btn-danger btn-sm hidden" data-action="confirm-revoke-cred" data-credential-id="${escapeHtml(cred.id)}">Confirm</button>` +
    `<button type="button" class="btn btn-ghost btn-sm hidden" data-action="cancel-revoke-cred" data-credential-id="${escapeHtml(cred.id)}">Cancel</button>` +
    `</div>` +
    `</li>`
  );
}

function sanitizeReturnTo(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return undefined;
  }
  return trimmed;
}

function renderScopeBadges(scope: string | undefined): string {
  const tokens = (scope ?? "")
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (!tokens.length) {
    return `<span class="badge badge-muted">openid</span>`;
  }
  return tokens.map((s) => `<span class="badge badge-neutral">${escapeHtml(s)}</span>`).join("");
}

function formatEpochIso(seconds: number | null | undefined): string {
  if (!seconds || !Number.isFinite(seconds)) return "-";
  return new Date(seconds * 1000).toISOString().replace(".000Z", "Z");
}

function formatDurationLabel(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

function renderOtcStatusBadge(status: OtcSummary["status"]): string {
  switch (status) {
    case "pending":
      return `<span class="badge badge-accent">Unused</span>`;
    case "active_session":
      return `<span class="badge badge-warning">Active session</span>`;
    case "used":
      return `<span class="badge badge-neutral">Used</span>`;
    case "expired":
      return `<span class="badge badge-muted">Expired</span>`;
    case "revoked":
      return `<span class="badge badge-danger">Revoked</span>`;
  }
}

function renderOtcItem(otc: OtcSummary): string {
  const title = otc.label ? escapeHtml(otc.label) : "Untitled untrusted device";
  const canRevoke = otc.status === "pending" || otc.status === "active_session";
  const actionLabel = otc.status === "active_session" ? "Sign out device" : "Revoke";
  const expiryMeta =
    otc.status === "active_session" && otc.activeSessionExpiresAt
      ? `<span>Session expires: ${escapeHtml(formatEpochIso(otc.activeSessionExpiresAt))}</span>`
      : `<span>Code expires: ${escapeHtml(formatEpochIso(otc.expiresAt))}</span>`;
  const usedMeta = otc.usedAt
    ? `<span class="dot-sep" aria-hidden="true">·</span><span>Used: ${escapeHtml(otc.usedAt)}${otc.usedByIp ? ` (${escapeHtml(otc.usedByIp)})` : ""}</span>`
    : "";
  const actionHtml = canRevoke
    ? `<button type="button" class="btn btn-danger-ghost btn-sm" data-action="revoke-otc" data-otc-id="${escapeHtml(otc.id)}">${actionLabel}</button>`
    : "";
  return (
    `<li class="cred-item otc-item" data-otc-id="${escapeHtml(otc.id)}">` +
    `<div class="cred-meta">` +
    `<div class="cred-title-row">` +
    `<span class="cred-name">${title}</span>` +
    `<span class="badge badge-neutral input-mono">${escapeHtml(otc.codePrefix)}-••••-••••</span>` +
    renderOtcStatusBadge(otc.status) +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>Code TTL: ${escapeHtml(formatDurationLabel(otc.codeTtlSeconds))}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Session TTL: ${escapeHtml(formatDurationLabel(otc.sessionTtlSeconds))}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    expiryMeta +
    usedMeta +
    `</div>` +
    `</div>` +
    `<div class="cred-actions">${actionHtml}</div>` +
    `</li>`
  );
}

function renderSessionItem(sess: ActiveSessionSummary): string {
  const kindBadge = sess.isUntrusted
    ? `<span class="badge badge-warning">Untrusted (OTC)</span>`
    : `<span class="badge badge-success">Trusted MFA</span>`;
  const currentBadge = sess.isCurrent
    ? `<span class="badge badge-accent">Current device</span>`
    : "";
  const amrText = sess.amr.length ? sess.amr.join(", ") : "unknown";
  const uaLabel = sess.userAgent ? sess.userAgent.slice(0, 90) : "Unknown browser";
  const actionHtml = sess.isCurrent
    ? ""
    : `<button type="button" class="btn btn-danger-ghost btn-sm" data-action="revoke-session" data-session-id="${escapeHtml(sess.id)}">Sign out</button>`;
  return (
    `<li class="cred-item session-item" data-session-id="${escapeHtml(sess.id)}">` +
    `<div class="cred-meta">` +
    `<div class="cred-title-row">` +
    kindBadge +
    currentBadge +
    `<span class="badge badge-neutral">AMR: ${escapeHtml(amrText)}</span>` +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>IP: ${escapeHtml(sess.ipAddress ?? "unknown")}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Expires: ${escapeHtml(formatEpochIso(sess.expiresAt))}</span>` +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>${escapeHtml(uaLabel)}</span>` +
    `</div>` +
    `</div>` +
    `<div class="cred-actions">${actionHtml}</div>` +
    `</li>`
  );
}

function renderOwnedSshAgentItem(
  agent: SshAgentSummary,
  groupOptions: ReadonlyArray<GroupSummary>,
): string {
  const usersCsv = agent.allowedUsers.join(",");
  const hasGroup = Boolean(agent.allowedGroupId);
  const accessBadge = hasGroup
    ? agent.ownerStillInGroup
      ? `<span class="badge badge-group">Shared: ${escapeHtml(agent.allowedGroupName ?? "Group")}</span>`
      : `<span class="badge badge-warning">Group access paused</span>`
    : `<span class="badge badge-neutral">Owner only</span>`;
  const lastSeen = agent.lastSeenAt
    ? `${agent.lastSeenAt}${agent.lastSeenIp ? ` (${agent.lastSeenIp})` : ""}`
    : "Never";

  const staleOption =
    agent.allowedGroupId &&
    !groupOptions.some((g) => g.id === agent.allowedGroupId)
      ? `<option value="${escapeHtml(agent.allowedGroupId)}" selected disabled>${escapeHtml(agent.allowedGroupName ?? "Removed group")} (you are no longer a member)</option>`
      : "";
  const optionRows =
    `<option value=""${agent.allowedGroupId ? "" : " selected"}>Only me (private)</option>` +
    staleOption +
    groupOptions
      .map(
        (g) =>
          `<option value="${escapeHtml(g.id)}"${agent.allowedGroupId === g.id ? " selected" : ""}>Group: ${escapeHtml(g.name)}</option>`,
      )
      .join("");

  return (
    `<li class="cred-item ssh-agent-item" data-agent-id="${escapeHtml(agent.id)}">` +
    `<div class="cred-meta ssh-agent-meta">` +
    `<div class="cred-title-row">` +
    `<span class="cred-name ssh-agent-title">${escapeHtml(agent.name)}</span>` +
    `<span class="badge badge-neutral input-mono">${escapeHtml(agent.id)}</span>` +
    `<span class="badge badge-muted input-mono">${escapeHtml(agent.tokenPrefix)}…</span>` +
    accessBadge +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>Host: ${escapeHtml(agent.hostname)}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Last seen: ${escapeHtml(lastSeen)}</span>` +
    `</div>` +
    `<div class="ssh-agent-edit-grid">` +
    `<div class="field">` +
    `<label class="field-label">Display name</label>` +
    `<input class="input ssh-agent-name-input" type="text" maxlength="64" value="${escapeHtml(agent.name)}">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label">Allowed OS users</label>` +
    `<input class="input input-mono ssh-agent-users-input" type="text" value="${escapeHtml(usersCsv)}" placeholder="root,ubuntu">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label">Grant access to</label>` +
    `<select class="input ssh-agent-group-select">${optionRows}</select>` +
    `</div>` +
    `<div class="field">` +
    `<label class="checkbox-row">` +
    `<input type="checkbox" class="ssh-agent-group-root-checkbox"${agent.allowGroupRoot ? " checked" : ""}> ` +
    `<span>Allow group members to log in as root</span>` +
    `</label>` +
    `</div>` +
    `</div>` +
    `</div>` +
    `<div class="cred-actions">` +
    `<button type="button" class="btn btn-secondary btn-sm" data-action="save-ssh-agent" data-agent-id="${escapeHtml(agent.id)}">Save</button>` +
    `<button type="button" class="btn btn-danger-ghost btn-sm" data-action="revoke-ssh-agent" data-agent-id="${escapeHtml(agent.id)}">Unlink</button>` +
    `</div>` +
    `</li>`
  );
}

function renderSharedSshAgentItem(agent: SshAgentSummary): string {
  const lastSeen = agent.lastSeenAt
    ? `${agent.lastSeenAt}${agent.lastSeenIp ? ` (${agent.lastSeenIp})` : ""}`
    : "Never";
  return (
    `<li class="cred-item">` +
    `<div class="cred-meta">` +
    `<div class="cred-title-row">` +
    `<span class="cred-name">${escapeHtml(agent.name)}</span>` +
    `<span class="badge badge-neutral input-mono">${escapeHtml(agent.id)}</span>` +
    `<span class="badge badge-group">Via group: ${escapeHtml(agent.allowedGroupName ?? "Group")}</span>` +
    `</div>` +
    `<div class="cred-dates">` +
    `<span>Host: ${escapeHtml(agent.hostname)}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Owner: ${escapeHtml(agent.ownerEmail)}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Users: ${escapeHtml(agent.allowedUsers.join(", "))}</span>` +
    `<span class="dot-sep" aria-hidden="true">·</span>` +
    `<span>Last seen: ${escapeHtml(lastSeen)}</span>` +
    `</div>` +
    `</div>` +
    `</li>`
  );
}

function renderPortalHeader(opts: {
  displayName: string;
  userEmail: string;
  groups: ReadonlyArray<string>;
}): string {
  return (
    `<header class="portal-header">` +
    `<div class="portal-header-inner">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<div class="user-summary">` +
    `<div class="user-text">` +
    `<div class="user-display-name">${escapeHtml(opts.displayName)}</div>` +
    `<div class="user-email">${escapeHtml(opts.userEmail)}</div>` +
    `</div>` +
    `<div class="group-badges">${renderGroupBadges(opts.groups)}</div>` +
    `<a class="btn btn-ghost btn-sm" href="/logout">Logout options</a>` +
    `<button type="button" id="btn-logout" class="btn btn-ghost btn-sm">Sign out</button>` +
    `</div>` +
    `</div>` +
    `</header>`
  );
}

export function renderLoginPage(props: LoginPageProps): string {
  const safeReturnTo = sanitizeReturnTo(props.returnTo);
  const targetLabel = props.clientName
    ? `Sign in to continue to ${props.clientName}`
    : "Sign in with your Zero-Trust identity";

  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const content =
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="login-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<h1 id="login-heading" class="card-title">Welcome back</h1>` +
    `<p class="card-subtitle">${escapeHtml(targetLabel)}</p>` +
    `</header>` +
    errorBanner +
    `<div class="alert alert-info hidden" role="status" id="status-banner"></div>` +
    `<div id="login-methods-container">` +
    `<div class="tab-list" role="tablist" aria-label="Sign-in methods">` +
    `<button type="button" role="tab" id="tab-passkey" class="tab-btn is-active" aria-selected="true" aria-controls="panel-passkey" data-tab="passkey">Passkey</button>` +
    `<button type="button" role="tab" id="tab-u2f" class="tab-btn" aria-selected="false" aria-controls="panel-u2f" data-tab="u2f">Security Key</button>` +
    `<button type="button" role="tab" id="tab-totp" class="tab-btn" aria-selected="false" aria-controls="panel-totp" data-tab="totp">Authenticator</button>` +
    `<button type="button" role="tab" id="tab-otc" class="tab-btn" aria-selected="false" aria-controls="panel-otc" data-tab="otc">One-Time Code</button>` +
    `</div>` +
    `<div id="panel-passkey" class="tab-panel" role="tabpanel" aria-labelledby="tab-passkey">` +
    `<p class="panel-hint">Use Face ID, Touch ID, Windows Hello, or a synced passkey for passwordless sign-in.</p>` +
    `<div class="field">` +
    `<label class="field-label" for="passkey-autofill">Saved passkey (optional autofill)</label>` +
    `<input id="passkey-autofill" class="input" type="text" name="username" autocomplete="username webauthn" placeholder="you@j7n.moe">` +
    `</div>` +
    `<button type="button" id="btn-passkey-signin" class="btn btn-primary btn-block">Sign in with Passkey</button>` +
    `</div>` +
    `<div id="panel-u2f" class="tab-panel hidden" role="tabpanel" aria-labelledby="tab-u2f">` +
    `<p class="panel-hint">Security key login requires your password. Use the Passkey tab for passwordless sign-in.</p>` +
    `<form id="form-u2f" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="u2f-identifier">Email or username</label>` +
    `<input id="u2f-identifier" class="input" type="text" name="identifier" autocomplete="username" placeholder="you@j7n.moe" required>` +
    `</div>` +
    `<div class="field" id="u2f-password-field">` +
    `<label class="field-label" for="u2f-password">Password</label>` +
    `<input id="u2f-password" class="input" type="password" name="password" autocomplete="current-password" placeholder="Enter your password" required>` +
    `</div>` +
    `<button type="submit" id="btn-u2f-signin" class="btn btn-primary btn-block">Continue with Security Key</button>` +
    `</form>` +
    `</div>` +
    `<div id="panel-totp" class="tab-panel hidden" role="tabpanel" aria-labelledby="tab-totp">` +
    `<p class="panel-hint">Sign in using your password and a 6-digit authenticator code or recovery code.</p>` +
    `<form id="form-totp" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="totp-identifier">Email or username</label>` +
    `<input id="totp-identifier" class="input" type="text" name="identifier" autocomplete="username" placeholder="you@j7n.moe" required>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="totp-password">Password</label>` +
    `<input id="totp-password" class="input" type="password" name="password" autocomplete="current-password" placeholder="Enter your password" required>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="totp-code">6-digit code or recovery code</label>` +
    `<input id="totp-code" class="input input-mono" type="text" name="code" inputmode="text" autocomplete="one-time-code" placeholder="123456 or XXXX-XXXX-XXXX" required>` +
    `</div>` +
    `<button type="submit" id="btn-totp-signin" class="btn btn-primary btn-block">Verify and Sign in</button>` +
    `</form>` +
    `</div>` +
    `<div id="panel-otc" class="tab-panel hidden" role="tabpanel" aria-labelledby="tab-otc">` +
    `<p class="panel-hint">Enter a temporary single-use code generated from a trusted device. This creates a time-limited untrusted session with no credential or SSH access.</p>` +
    `<form id="form-otc" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="otc-code">One-time login code</label>` +
    `<input id="otc-code" class="input input-mono device-code-input" type="text" name="code" autocomplete="one-time-code" maxlength="20" placeholder="XXXX-XXXX-XXXX" required>` +
    `</div>` +
    `<button type="submit" id="btn-otc-signin" class="btn btn-primary btn-block">Sign in with One-Time Code</button>` +
    `</form>` +
    `</div>` +
    `</div>` +
    `<section id="stepup-container" class="stepup-box hidden" aria-labelledby="stepup-heading">` +
    `<h2 id="stepup-heading" class="section-title">Additional verification required</h2>` +
    `<p class="panel-hint">Your passkey did not perform user verification. Confirm your identity with a second factor.</p>` +
    `<div id="stepup-method-tabs" class="segmented hidden" role="group" aria-label="Verification method"></div>` +
    `<form id="form-stepup" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" id="stepup-input-label" for="stepup-input">Password</label>` +
    `<input id="stepup-input" class="input" type="password" autocomplete="current-password" required>` +
    `</div>` +
    `<div class="row-actions">` +
    `<button type="submit" id="btn-stepup-submit" class="btn btn-primary">Verify</button>` +
    `<button type="button" id="btn-stepup-cancel" class="btn btn-ghost">Back</button>` +
    `</div>` +
    `</form>` +
    `</section>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">RP: ${escapeHtml(props.rpId)}</span>` +
    `<span class="footer-links"><a class="footer-link" href="/logout">Sign out</a> · <a class="footer-link" href="/">Home</a></span>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Sign in · j7n Zero-Trust SSO",
    rootAttrs: {
      "data-page": "login",
      "data-csrf": props.csrfToken,
      "data-authorize-query": props.authorizeQuery,
      "data-rp-id": props.rpId,
      "data-return-to": safeReturnTo,
    },
    content,
  });
}

export function renderDevicePage(props: DevicePageProps): string {
  const clientLabel = props.clientName || "j7n SSH CLI";
  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const decisionClass =
    props.decision === "approved"
      ? "device-decision-box alert-success"
      : props.decision === "denied"
        ? "device-decision-box alert-error"
        : "device-decision-box hidden";

  const decisionTitle =
    props.decision === "approved"
      ? "Device authorized"
      : props.decision === "denied"
        ? "Authorization denied"
        : "";

  const decisionBody =
    props.decision === "approved"
      ? "You can return to your terminal now. Your CLI will finish issuing your short-lived SSH certificate."
      : props.decision === "denied"
        ? "The request was denied and no token or certificate was issued. You may close this window."
        : "";

  const formWrapClass = props.decision ? "hidden" : "stack-sm";

  const content =
    renderPortalHeader({
      displayName: props.displayName,
      userEmail: props.userEmail,
      groups: props.groups,
    }) +
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="device-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">Device Authorization</span></div>` +
    `<h1 id="device-heading" class="card-title">Authorize CLI device</h1>` +
    `<p class="card-subtitle">Confirm the verification code shown in your terminal before approving access.</p>` +
    `</header>` +
    errorBanner +
    `<div class="device-client-box">` +
    `<div class="device-client-row">` +
    `<span class="field-label">Client</span>` +
    `<span class="device-client-name">${escapeHtml(clientLabel)}</span>` +
    `</div>` +
    `<div class="device-client-row">` +
    `<span class="field-label">Requested scopes</span>` +
    `<div class="scope-badges">${renderScopeBadges(props.scope)}</div>` +
    `</div>` +
    `</div>` +
    `<section id="device-decision-panel" class="${decisionClass}" role="status">` +
    `<h2 id="device-decision-title" class="section-title">${escapeHtml(decisionTitle)}</h2>` +
    `<p id="device-decision-body" class="panel-hint">${escapeHtml(decisionBody)}</p>` +
    `<a class="btn btn-secondary btn-sm" href="/account">Go to Account</a>` +
    `</section>` +
    `<div id="device-form-section" class="${formWrapClass}">` +
    `<form id="form-device-auth" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="device-user-code">Device verification code</label>` +
    `<input id="device-user-code" class="input input-mono device-code-input" type="text" name="userCode" autocomplete="one-time-code" maxlength="16" placeholder="XXXX-XXXX" value="${escapeHtml(props.userCode ?? "")}" required>` +
    `</div>` +
    `<div class="row-actions device-actions">` +
    `<button type="submit" id="btn-device-approve" class="btn btn-primary" data-device-action="approve">Approve</button>` +
    `<button type="button" id="btn-device-deny" class="btn btn-danger-ghost" data-device-action="deny">Deny</button>` +
    `</div>` +
    `</form>` +
    `</div>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">Signed in as ${escapeHtml(props.userEmail)}</span>` +
    `<a class="footer-link" href="/account">Account</a>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Authorize device · j7n Zero-Trust SSO",
    bodyClass: "body-portal",
    rootAttrs: {
      "data-page": "device",
      "data-csrf": props.csrfToken,
    },
    content,
  });
}

export function renderSshApprovePage(props: SshApprovePageProps): string {
  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const hasSession = Boolean(props.routerName && props.targetUser && props.userCode);
  const ipMismatch = Boolean(
    hasSession &&
      props.sshClientIp &&
      props.browserIp &&
      props.sshClientIp !== props.browserIp,
  );
  const ipWarningBanner = ipMismatch
    ? `<div class="alert alert-warning" role="alert">The SSH connection originated from <strong>${escapeHtml(props.sshClientIp ?? "")}</strong>, while your browser IP is <strong>${escapeHtml(props.browserIp ?? "")}</strong>. Only approve if you initiated this SSH login.</div>`
    : "";
  const legacyNoticeBanner = props.isLegacySharedToken
    ? `<div class="alert alert-warning" role="alert">Legacy shared-token agent: host identity is not bound to a per-agent token. Issued certificates are restricted to local loopback (<code>127.0.0.1/32,::1/128</code>). Consider migrating to interactive agent linking.</div>`
    : "";

  const targetBadgeClass =
    props.targetUser === "root" ? "badge badge-warning" : "badge badge-group";

  const detailsBox = hasSession
    ? `<div class="device-client-box">` +
      `<div class="device-client-row">` +
      `<span class="field-label">Target Router</span>` +
      `<span class="device-client-name">${escapeHtml(props.routerName ?? "")}</span>` +
      `</div>` +
      `<div class="device-client-row">` +
      `<span class="field-label">Target Account</span>` +
      `<div class="scope-badges"><span class="${targetBadgeClass}">${escapeHtml(props.targetUser ?? "")}</span></div>` +
      `</div>` +
      `<div class="device-client-row">` +
      `<span class="field-label">SSH Client IP (agent-reported)</span>` +
      `<span class="input-mono">${escapeHtml(props.sshClientIp ?? "unknown")}</span>` +
      `</div>` +
      `<div class="device-client-row">` +
      `<span class="field-label">Agent Source IP (verified)</span>` +
      `<span class="input-mono">${escapeHtml(props.agentIp ?? "unknown")}</span>` +
      `</div>` +
      (props.agentOwnerEmail
        ? `<div class="device-client-row">` +
          `<span class="field-label">Agent Owner</span>` +
          `<span class="input-mono">${escapeHtml(props.agentOwnerEmail)}</span>` +
          `</div>`
        : "") +
      (props.accessGrantLabel
        ? `<div class="device-client-row">` +
          `<span class="field-label">Access Grant</span>` +
          `<div class="scope-badges"><span class="badge badge-group">${escapeHtml(props.accessGrantLabel)}</span></div>` +
          `</div>`
        : "") +
      `</div>`
    : "";

  const decisionClass =
    props.decision === "approved"
      ? "device-decision-box alert-success"
      : props.decision === "denied"
        ? "device-decision-box alert-error"
        : "device-decision-box hidden";

  const decisionTitle =
    props.decision === "approved"
      ? "SSH login approved"
      : props.decision === "denied"
        ? "SSH login denied"
        : "";

  const decisionBody =
    props.decision === "approved"
      ? "SSH login approved — return to your terminal."
      : props.decision === "denied"
        ? "SSH login denied. No certificate was issued. You may close this window."
        : "";

  const formWrapClass =
    props.decision || props.canDecide === false ? "hidden" : "stack-sm";
  const readonlyAttr = hasSession ? " readonly" : "";

  const content =
    renderPortalHeader({
      displayName: props.displayName,
      userEmail: props.userEmail,
      groups: props.groups,
    }) +
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="ssh-approve-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">SSH Login Approval</span></div>` +
    `<h1 id="ssh-approve-heading" class="card-title">Approve SSH connection</h1>` +
    `<p class="card-subtitle">Confirm the router, account, and verification code shown in your terminal before approving.</p>` +
    `</header>` +
    errorBanner +
    legacyNoticeBanner +
    ipWarningBanner +
    detailsBox +
    `<section id="ssh-decision-panel" class="${decisionClass}" role="status">` +
    `<h2 id="ssh-decision-title" class="section-title">${escapeHtml(decisionTitle)}</h2>` +
    `<p id="ssh-decision-body" class="panel-hint">${escapeHtml(decisionBody)}</p>` +
    `<a class="btn btn-secondary btn-sm" href="/account">Go to Account</a>` +
    `</section>` +
    `<div id="ssh-approve-form-section" class="${formWrapClass}">` +
    `<form id="form-ssh-approve" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-approve-code">Verification code</label>` +
    `<input id="ssh-approve-code" class="input input-mono device-code-input" type="text" name="code" autocomplete="one-time-code" maxlength="16" placeholder="XXXX-XXXX" value="${escapeHtml(props.userCode ?? "")}"${readonlyAttr} required>` +
    `</div>` +
    `<div class="row-actions device-actions">` +
    `<button type="submit" id="btn-ssh-approve" class="btn btn-primary" data-ssh-action="approve"${hasSession ? "" : ""}>Approve SSH Login</button>` +
    `<button type="button" id="btn-ssh-deny" class="btn btn-danger-ghost" data-ssh-action="deny">Deny</button>` +
    `</div>` +
    `</form>` +
    `</div>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">Signed in as ${escapeHtml(props.userEmail)}</span>` +
    `<a class="footer-link" href="/account">Account</a>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Approve SSH login · j7n Zero-Trust SSO",
    bodyClass: "body-portal",
    rootAttrs: {
      "data-page": "ssh-approve",
      "data-csrf": props.csrfToken,
    },
    content,
  });
}

export function renderSshLinkPage(props: SshLinkPageProps): string {
  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const hasSession = Boolean(props.routerName && props.userCode);
  const ipMismatch = Boolean(
    hasSession &&
      props.agentIp &&
      props.browserIp &&
      props.agentIp !== props.browserIp,
  );
  const ipWarningBanner = ipMismatch
    ? `<div class="alert alert-warning" role="alert">The agent link request originated from <strong>${escapeHtml(props.agentIp ?? "")}</strong>, while your browser IP is <strong>${escapeHtml(props.browserIp ?? "")}</strong>. Only link if you started this installation.</div>`
    : "";

  const detailsBox = hasSession
    ? `<div class="device-client-box">` +
      `<div class="device-client-row">` +
      `<span class="field-label">Agent Hostname</span>` +
      `<span class="device-client-name">${escapeHtml(props.routerName ?? "")}</span>` +
      `</div>` +
      `<div class="device-client-row">` +
      `<span class="field-label">Agent IP</span>` +
      `<span class="input-mono">${escapeHtml(props.agentIp ?? "unknown")}</span>` +
      `</div>` +
      `<div class="device-client-row">` +
      `<span class="field-label">Owner</span>` +
      `<span class="input-mono">${escapeHtml(props.userEmail)}</span>` +
      `</div>` +
      `</div>`
    : "";

  const groupOptionRows =
    `<option value="" selected>Only me (${escapeHtml(props.userEmail)})</option>` +
    props.groupOptions
      .map((g) => `<option value="${escapeHtml(g.id)}">Group: ${escapeHtml(g.name)}</option>`)
      .join("");

  const decisionClass =
    props.decision === "approved"
      ? "device-decision-box alert-success"
      : props.decision === "denied"
        ? "device-decision-box alert-error"
        : "device-decision-box hidden";

  const formWrapClass = props.decision ? "hidden" : "stack-sm";
  const readonlyAttr = hasSession ? " readonly" : "";

  const content =
    renderPortalHeader({
      displayName: props.displayName,
      userEmail: props.userEmail,
      groups: props.groups,
    }) +
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="ssh-link-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">Link SSH Agent</span></div>` +
    `<h1 id="ssh-link-heading" class="card-title">Register SSH agent</h1>` +
    `<p class="card-subtitle">Verify the code shown by the installer and choose who can approve SSH logins to this host.</p>` +
    `</header>` +
    errorBanner +
    ipWarningBanner +
    detailsBox +
    `<section id="ssh-link-decision-panel" class="${decisionClass}" role="status">` +
    `<h2 id="ssh-link-decision-title" class="section-title"></h2>` +
    `<p id="ssh-link-decision-body" class="panel-hint"></p>` +
    `<a class="btn btn-secondary btn-sm" href="/account">Manage SSH Agents</a>` +
    `</section>` +
    `<div id="ssh-link-form-section" class="${formWrapClass}">` +
    `<form id="form-ssh-link" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-link-code">Verification code</label>` +
    `<input id="ssh-link-code" class="input input-mono device-code-input" type="text" name="code" autocomplete="one-time-code" maxlength="16" placeholder="XXXX-XXXX" value="${escapeHtml(props.userCode ?? "")}"${readonlyAttr} required>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-link-name">Display name</label>` +
    `<input id="ssh-link-name" class="input" type="text" name="name" maxlength="64" placeholder="my-server" value="${escapeHtml(props.routerName ?? "")}">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-link-users">Allowed OS accounts <span class="label-optional">(comma-separated)</span></label>` +
    `<input id="ssh-link-users" class="input input-mono" type="text" name="allowedUsers" placeholder="root,ubuntu" value="${escapeHtml(props.allowedUsersCsv ?? "root,ubuntu")}">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-link-group">Grant SSH access to</label>` +
    `<select id="ssh-link-group" class="input" name="allowedGroupId">${groupOptionRows}</select>` +
    `<p class="panel-hint">Only members of the selected group (while you remain in that group) can approve logins to this agent. You can change or revoke this anytime in /account.</p>` +
    `</div>` +
    `<div class="field">` +
    `<label class="checkbox-row">` +
    `<input id="ssh-link-allow-group-root" type="checkbox" name="allowGroupRoot"> ` +
    `<span>Allow group members to log in as root</span>` +
    `</label>` +
    `<p class="panel-hint">Unchecked by default. When disabled, only the agent owner (or admins) can approve root SSH logins on this host.</p>` +
    `</div>` +
    `<div class="row-actions device-actions">` +
    `<button type="submit" id="btn-ssh-link-approve" class="btn btn-primary" data-ssh-link-action="approve">Link SSH Agent</button>` +
    `<button type="button" id="btn-ssh-link-deny" class="btn btn-danger-ghost" data-ssh-link-action="deny">Deny</button>` +
    `</div>` +
    `</form>` +
    `</div>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">Signed in as ${escapeHtml(props.userEmail)}</span>` +
    `<a class="footer-link" href="/account">Account</a>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Link SSH agent · j7n Zero-Trust SSO",
    bodyClass: "body-portal",
    rootAttrs: {
      "data-page": "ssh-link",
      "data-csrf": props.csrfToken,
    },
    content,
  });
}

export function renderEnrollPage(props: EnrollPageProps): string {
  const inviteBanner = props.inviteToken
    ? `<div class="alert alert-info" role="status">Complete setup below to enroll your credentials and activate your Zero-Trust account.</div>`
    : "";

  const flashBanner = props.flashMessage
    ? `<div class="alert alert-success" role="status" id="flash-alert">${escapeHtml(props.flashMessage)}</div>`
    : `<div class="alert alert-success hidden" role="status" id="flash-alert"></div>`;

  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const recoveryCodes = props.recoveryCodesOnce && props.recoveryCodesOnce.length > 0
    ? props.recoveryCodesOnce
    : null;

  const recoveryPanelClass = recoveryCodes ? "card recovery-card" : "card recovery-card hidden";
  const recoveryGrid = recoveryCodes
    ? recoveryCodes.map((c) => `<li class="recovery-code">${escapeHtml(c)}</li>`).join("")
    : "";

  const hasTotpSetup = Boolean(props.totpSetup);
  const safeQr = props.totpSetup
    ? sanitizeTrustedQrSvg(props.totpSetup.qrSvg, props.totpSetup.otpauthUri)
    : "";
  const secretBase32 = props.totpSetup ? props.totpSetup.secretBase32 : "";
  const otpauthHref = props.totpSetup ? sanitizeOtpauthHref(props.totpSetup.otpauthUri) : "#";
  const otpauthDisplay = props.totpSetup ? props.totpSetup.otpauthUri : "";

  const currentPwGroupClass = props.hasPassword ? "field" : "field hidden";
  const pwStatusBadge = props.hasPassword
    ? `<span id="badge-password-status" class="badge badge-success">Set</span>`
    : `<span id="badge-password-status" class="badge badge-warning">Not set</span>`;

  const totpStatusBadge = props.hasTotp
    ? `<span id="badge-totp-status" class="badge badge-success">Enabled</span>`
    : `<span id="badge-totp-status" class="badge badge-muted">Not enabled</span>`;

  const credsHtml = props.credentials.length
    ? props.credentials.map(renderCredentialItem).join("")
    : "";
  const emptyCredsClass = props.credentials.length ? "empty-state hidden" : "empty-state";

  const otcList = props.oneTimeCodes ?? [];
  const otcItemsHtml = otcList.length ? otcList.map(renderOtcItem).join("") : "";
  const otcEmptyClass = otcList.length ? "empty-state hidden" : "empty-state";

  const sessionsList = props.activeSessions ?? [];
  const sessionsHtml = sessionsList.length ? sessionsList.map(renderSessionItem).join("") : "";
  const sessionsEmptyClass = sessionsList.length ? "empty-state hidden" : "empty-state";
  const otherSessionsCount = sessionsList.filter((s) => !s.isCurrent).length;

  const groupOptions = props.userGroupOptions ?? [];
  const ownedAgents = props.ownedSshAgents ?? [];
  const ownedAgentsHtml = ownedAgents.length
    ? ownedAgents.map((agent) => renderOwnedSshAgentItem(agent, groupOptions)).join("")
    : "";
  const ownedAgentsEmptyClass = ownedAgents.length ? "empty-state hidden" : "empty-state";
  const sharedAgents = props.sharedSshAgents ?? [];
  const sharedAgentsSection = sharedAgents.length
    ? `<div class="otc-history">` +
      `<h3 class="section-subtitle">Shared with your groups</h3>` +
      `<ul id="shared-ssh-agents-list" class="cred-list">${sharedAgents.map(renderSharedSshAgentItem).join("")}</ul>` +
      `</div>`
    : "";
  const installIdpUrl = (props.issuerUrl ?? `https://${props.rpId}`).replace(/\/+$/, "");
  const installCmd = `curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash -s -- --idp-url ${installIdpUrl}`;

  const trustedPortalCards = props.isTrustedPortal
    ? `<section class="card creds-card" aria-labelledby="ssh-agents-heading">` +
      `<div class="card-head">` +
      `<div>` +
      `<h2 id="ssh-agents-heading" class="section-title">Registered SSH Agents</h2>` +
      `<p class="panel-hint">Link Linux hosts interactively without sharing global bearer tokens. Each linked agent uses isolated <code>bh-agent.&lt;id&gt;.&lt;user&gt;</code> certificate principals and can be shared with one of your identity groups.</p>` +
      `</div>` +
      `<a class="btn btn-secondary btn-sm" href="/ssh/link">Enter link code</a>` +
      `</div>` +
      `<div class="field ssh-agent-install-box">` +
      `<label class="field-label" for="ssh-agent-install-cmd">Install &amp; link a new SSH agent</label>` +
      `<div class="copy-row">` +
      `<input id="ssh-agent-install-cmd" class="input input-mono" type="text" readonly value="${escapeHtml(installCmd)}">` +
      `<button type="button" id="btn-copy-agent-install" class="btn btn-primary btn-sm">Copy command</button>` +
      `</div>` +
      `</div>` +
      `<div class="otc-history">` +
      `<h3 class="section-subtitle">Your linked agents</h3>` +
      `<p id="ssh-agents-empty" class="${ownedAgentsEmptyClass}">No SSH agents linked to your account yet.</p>` +
      `<ul id="ssh-agents-list" class="cred-list">${ownedAgentsHtml}</ul>` +
      `</div>` +
      sharedAgentsSection +
      `</section>` +
      `<section class="card creds-card" aria-labelledby="otc-heading">` +
      `<div class="card-head">` +
      `<div>` +
      `<h2 id="otc-heading" class="section-title">Temporary One-Time Login Code (Untrusted Device)</h2>` +
      `<p class="panel-hint">Generate a single-use, time-limited code for a shared or untrusted browser. Untrusted sessions cannot manage credentials, approve CLI devices, or mint SSH certificates.</p>` +
      `</div>` +
      `<span class="badge badge-warning">Single-use</span>` +
      `</div>` +
      `<form id="form-otc-create" class="stack-sm" novalidate>` +
      `<div class="otc-form-row">` +
      `<div class="field">` +
      `<label class="field-label" for="otc-label-input">Device label <span class="label-optional">(optional)</span></label>` +
      `<input id="otc-label-input" class="input" type="text" name="label" maxlength="64" placeholder="Library PC, Hotel Kiosk...">` +
      `</div>` +
      `<div class="field">` +
      `<label class="field-label" for="otc-code-ttl-select">Code valid for</label>` +
      `<select id="otc-code-ttl-select" class="input" name="codeTtlSeconds">` +
      `<option value="300" selected>5 minutes</option>` +
      `<option value="900">15 minutes</option>` +
      `<option value="3600">1 hour</option>` +
      `</select>` +
      `</div>` +
      `<div class="field">` +
      `<label class="field-label" for="otc-session-ttl-select">Untrusted session duration</label>` +
      `<select id="otc-session-ttl-select" class="input" name="sessionTtlSeconds">` +
      `<option value="900">15 minutes</option>` +
      `<option value="3600" selected>1 hour</option>` +
      `<option value="14400">4 hours</option>` +
      `<option value="43200">12 hours</option>` +
      `</select>` +
      `</div>` +
      `</div>` +
      `<div class="row-actions">` +
      `<button type="submit" id="btn-otc-create" class="btn btn-primary">Generate One-Time Code</button>` +
      `</div>` +
      `</form>` +
      `<div id="otc-output-panel" class="otc-output hidden">` +
      `<div class="otc-qr-wrap" id="otc-qr-container"></div>` +
      `<div class="totp-details stack-sm">` +
      `<div class="field">` +
      `<label class="field-label" for="otc-generated-code">One-time code (shown once)</label>` +
      `<div class="copy-row">` +
      `<input id="otc-generated-code" class="input input-mono otc-code-display" type="text" readonly value="">` +
      `<button type="button" id="btn-copy-otc-code" class="btn btn-primary btn-sm">Copy code</button>` +
      `</div>` +
      `</div>` +
      `<div class="field">` +
      `<label class="field-label" for="otc-generated-link">Quick-login link</label>` +
      `<div class="copy-row">` +
      `<input id="otc-generated-link" class="input input-mono" type="text" readonly value="">` +
      `<button type="button" id="btn-copy-otc-link" class="btn btn-secondary btn-sm">Copy link</button>` +
      `</div>` +
      `</div>` +
      `<p class="panel-hint" id="otc-output-meta">Note: Cloudflare Access enforces a 1-hour policy timeout for OTC logins across Cloudflare Access apps. Use /logout on the untrusted browser or revoke below when done.</p>` +
      `</div>` +
      `</div>` +
      `<div class="otc-history">` +
      `<h3 class="section-subtitle">Recent one-time codes</h3>` +
      `<p id="otc-empty" class="${otcEmptyClass}">No one-time codes generated yet.</p>` +
      `<ul id="otc-list" class="cred-list">${otcItemsHtml}</ul>` +
      `</div>` +
      `</section>` +
      `<section class="card creds-card" aria-labelledby="sessions-heading">` +
      `<div class="card-head">` +
      `<div>` +
      `<h2 id="sessions-heading" class="section-title">Active Sessions &amp; Remote Logout</h2>` +
      `<p class="panel-hint">Monitor signed-in browsers and remotely terminate untrusted or lost devices. Signing out here invalidates that browser's SSO session immediately.</p>` +
      `</div>` +
      `<button type="button" id="btn-revoke-other-sessions" class="btn btn-danger-ghost btn-sm"${otherSessionsCount === 0 ? " disabled" : ""}>Sign out all other devices</button>` +
      `</div>` +
      `<p id="sessions-empty" class="${sessionsEmptyClass}">No active SSO sessions found.</p>` +
      `<ul id="sessions-list" class="cred-list">${sessionsHtml}</ul>` +
      `</section>`
    : "";

  const content =
    `<header class="portal-header">` +
    `<div class="portal-header-inner">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<div class="user-summary">` +
    `<div class="user-text">` +
    `<div class="user-display-name">${escapeHtml(props.displayName)}</div>` +
    `<div class="user-email">${escapeHtml(props.userEmail)}</div>` +
    `</div>` +
    `<div class="group-badges">${renderGroupBadges(props.groups)}</div>` +
    `<a class="btn btn-ghost btn-sm" href="/logout">Logout options</a>` +
    `<button type="button" id="btn-logout" class="btn btn-ghost btn-sm">Sign out</button>` +
    `</div>` +
    `</div>` +
    `</header>` +
    `<main class="portal-main">` +
    `<div class="page-intro">` +
    `<h1 class="page-title">${props.inviteToken ? "Set up your account" : "Security &amp; credentials"}</h1>` +
    `<p class="page-subtitle">Manage passkeys, hardware security keys, authenticator apps, and your password for ${escapeHtml(props.rpId)}.</p>` +
    `</div>` +
    inviteBanner +
    flashBanner +
    errorBanner +
    `<section id="recovery-codes-panel" class="${recoveryPanelClass}" aria-labelledby="recovery-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="recovery-heading" class="section-title">Save your one-time recovery codes</h2>` +
    `<p class="panel-hint">These codes are shown only once. Store them securely in a password manager; each code can be used once if you lose your authenticator.</p>` +
    `</div>` +
    `<span class="badge badge-warning">Shown once</span>` +
    `</div>` +
    `<ul id="recovery-codes-list" class="recovery-grid">${recoveryGrid}</ul>` +
    `<div class="row-actions">` +
    `<button type="button" id="btn-copy-recovery" class="btn btn-primary btn-sm">Copy codes</button>` +
    `<button type="button" id="btn-download-recovery" class="btn btn-secondary btn-sm">Download .txt</button>` +
    `</div>` +
    `</section>` +
    `<div class="portal-grid">` +
    `<section class="card" aria-labelledby="password-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="password-heading" class="section-title">Password</h2>` +
    `<p class="panel-hint">Used alongside Security Key (U2F) or Authenticator (TOTP) sign-in. Minimum 12 characters.</p>` +
    `</div>` +
    pwStatusBadge +
    `</div>` +
    `<form id="form-password" class="stack-sm" novalidate>` +
    `<div class="${currentPwGroupClass}" id="current-password-group">` +
    `<label class="field-label" for="current-password">Current password</label>` +
    `<input id="current-password" class="input" type="password" name="currentPassword" autocomplete="current-password" placeholder="Enter current password">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="new-password">New password</label>` +
    `<input id="new-password" class="input" type="password" name="newPassword" autocomplete="new-password" minlength="12" placeholder="At least 12 characters" required>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="confirm-password">Confirm new password</label>` +
    `<input id="confirm-password" class="input" type="password" name="confirmPassword" autocomplete="new-password" minlength="12" placeholder="Repeat new password" required>` +
    `</div>` +
    `<button type="submit" id="btn-save-password" class="btn btn-primary">Save password</button>` +
    `</form>` +
    `</section>` +
    `<section class="card" aria-labelledby="passkey-reg-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="passkey-reg-heading" class="section-title">Passkey (Discoverable)</h2>` +
    `<p class="panel-hint">Primary 1-click sign-in using Touch ID, Face ID, Windows Hello, or a password manager.</p>` +
    `</div>` +
    `<span class="badge badge-accent">Recommended</span>` +
    `</div>` +
    `<form id="form-register-passkey" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="passkey-name">Device name</label>` +
    `<input id="passkey-name" class="input" type="text" name="name" maxlength="64" placeholder="MacBook Touch ID" required>` +
    `</div>` +
    `<button type="submit" id="btn-register-passkey" class="btn btn-primary">Register Passkey</button>` +
    `</form>` +
    `</section>` +
    `<section class="card" aria-labelledby="u2f-reg-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="u2f-reg-heading" class="section-title">Security Key (FIDO U2F / YubiKey)</h2>` +
    `<p class="panel-hint">Register a roaming cross-platform hardware key for tap-only second-factor verification.</p>` +
    `</div>` +
    `<span class="badge badge-neutral">CTAP1 / U2F</span>` +
    `</div>` +
    `<form id="form-register-u2f" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="u2f-name">Key label</label>` +
    `<input id="u2f-name" class="input" type="text" name="name" maxlength="64" placeholder="YubiKey 5C Backup" required>` +
    `</div>` +
    `<button type="submit" id="btn-register-u2f" class="btn btn-secondary">Register Security Key</button>` +
    `</form>` +
    `</section>` +
    `<section class="card" aria-labelledby="totp-reg-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="totp-reg-heading" class="section-title">Authenticator App (TOTP)</h2>` +
    `<p class="panel-hint">Add a time-based 6-digit code app (1Password, Bitwarden, Authy, Google Authenticator).</p>` +
    `</div>` +
    totpStatusBadge +
    `</div>` +
    `<div class="stack-sm">` +
    `<button type="button" id="btn-totp-begin" class="btn btn-secondary">${props.hasTotp ? "Rotate Authenticator App" : "Set up Authenticator App"}</button>` +
    `<div id="totp-setup-panel" class="${hasTotpSetup ? "totp-setup" : "totp-setup hidden"}">` +
    `<div class="totp-qr-wrap" id="totp-qr-container">${safeQr}</div>` +
    `<div class="totp-details stack-sm">` +
    `<div class="field">` +
    `<label class="field-label" for="totp-secret-value">Manual setup key</label>` +
    `<div class="copy-row">` +
    `<input id="totp-secret-value" class="input input-mono" type="text" readonly value="${escapeHtml(secretBase32)}">` +
    `<button type="button" id="btn-copy-totp-secret" class="btn btn-ghost btn-sm">Copy</button>` +
    `</div>` +
    `</div>` +
    `<div class="field">` +
    `<span class="field-label">Provisioning URI</span>` +
    `<div class="copy-row">` +
    `<a id="totp-otpauth-link" class="uri-preview" href="${otpauthHref}">${escapeHtml(otpauthDisplay || "Open in authenticator app")}</a>` +
    `<button type="button" id="btn-copy-totp-uri" class="btn btn-ghost btn-sm">Copy</button>` +
    `</div>` +
    `</div>` +
    `<form id="form-totp-confirm" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="totp-confirm-code">Enter 6-digit code to activate</label>` +
    `<input id="totp-confirm-code" class="input input-mono" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="10" placeholder="123456" required>` +
    `</div>` +
    `<button type="submit" id="btn-totp-confirm" class="btn btn-primary">Confirm and Enable TOTP</button>` +
    `</form>` +
    `</div>` +
    `</div>` +
    `</div>` +
    `</section>` +
    `</div>` +
    `<section class="card creds-card" aria-labelledby="ssh-cert-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="ssh-cert-heading" class="section-title">SSH Certificate (1h Ephemeral)</h2>` +
    `<p class="panel-hint">Sign an OpenSSH Ed25519 user certificate using your active Zero-Trust MFA session. No static keys are stored on servers.</p>` +
    `</div>` +
    `<span class="badge badge-accent">Ed25519 CA</span>` +
    `</div>` +
    `<form id="form-ssh-sign" class="stack-sm" novalidate>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-pubkey-input">SSH public key</label>` +
    `<textarea id="ssh-pubkey-input" class="input input-mono textarea-ssh" name="publicKey" rows="3" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... you@host" required></textarea>` +
    `</div>` +
    `<div class="ssh-form-row">` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-principals-input">Principals <span class="label-optional">(optional, comma-separated)</span></label>` +
    `<input id="ssh-principals-input" class="input input-mono" type="text" name="principals" placeholder="Leave blank for authorized defaults">` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-ttl-select">Certificate lifetime</label>` +
    `<select id="ssh-ttl-select" class="input" name="ttlSeconds">` +
    `<option value="3600" selected>1 hour (3600s)</option>` +
    `<option value="14400">4 hours (14400s)</option>` +
    `<option value="43200">12 hours (43200s)</option>` +
    `</select>` +
    `</div>` +
    `</div>` +
    `<div class="row-actions">` +
    `<button type="submit" id="btn-ssh-sign" class="btn btn-primary">Sign Certificate</button>` +
    `</div>` +
    `</form>` +
    `<div id="ssh-cert-output-panel" class="ssh-cert-output hidden">` +
    `<div class="ssh-cert-meta">` +
    `<span class="badge badge-success" id="ssh-cert-serial">Serial: -</span>` +
    `<span class="badge badge-group" id="ssh-cert-principals">Principals: -</span>` +
    `<span class="badge badge-neutral" id="ssh-cert-expiry">Expires: -</span>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="ssh-cert-value">Signed certificate (id_ed25519-cert.pub)</label>` +
    `<textarea id="ssh-cert-value" class="input input-mono textarea-ssh" rows="4" readonly></textarea>` +
    `</div>` +
    `<div class="row-actions">` +
    `<button type="button" id="btn-copy-ssh-cert" class="btn btn-primary btn-sm">Copy certificate</button>` +
    `<button type="button" id="btn-download-ssh-cert" class="btn btn-secondary btn-sm">Download id_ed25519-cert.pub</button>` +
    `</div>` +
    `</div>` +
    `</section>` +
    `<section class="card creds-card" aria-labelledby="creds-heading">` +
    `<div class="card-head">` +
    `<div>` +
    `<h2 id="creds-heading" class="section-title">Registered WebAuthn Credentials</h2>` +
    `<p class="panel-hint">Active passkeys and hardware security keys linked to your account.</p>` +
    `</div>` +
    `</div>` +
    `<p id="creds-empty" class="${emptyCredsClass}">No passkeys or security keys registered yet.</p>` +
    `<ul id="credentials-list" class="cred-list">${credsHtml}</ul>` +
    `</section>` +
    trustedPortalCards +
    `</main>`;

  return renderDocument({
    title: `${props.inviteToken ? "Account setup" : "Security & credentials"} · j7n Zero-Trust SSO`,
    bodyClass: "body-portal",
    rootAttrs: {
      "data-page": "enroll",
      "data-csrf": props.csrfToken,
      "data-rp-id": props.rpId,
      "data-has-password": props.hasPassword ? "true" : "false",
      "data-has-totp": props.hasTotp ? "true" : "false",
      "data-has-invite": props.inviteToken ? "true" : "false",
      "data-access-logout-url": props.accessLogoutUrl,
    },
    content,
  });
}

export function renderHomePage(props: HomePageProps): string {
  const user = props.user ?? null;
  const isUntrusted = Boolean(user?.isUntrusted);

  const bodySection = user
    ? isUntrusted
      ? `<div class="home-user-card home-warning-card">` +
        `<div class="cred-title-row">` +
        `<span class="user-display-name">${escapeHtml(user.displayName)}</span>` +
        `<span class="badge badge-warning">Temporary Session (Untrusted Device)</span>` +
        `</div>` +
        `<div class="user-email">${escapeHtml(user.email)}</div>` +
        `<div class="cred-dates"><span>Expires: ${escapeHtml(formatEpochIso(user.expiresAt))}</span></div>` +
        `<p class="panel-hint">Credential management, CLI device approval, and SSH certificate signing are disabled on this device.</p>` +
        `</div>` +
        `<div class="stack-sm">` +
        `<button type="button" id="btn-logout-access" class="btn btn-primary btn-block">Sign out everywhere (SSO + Cloudflare Access)</button>` +
        `<button type="button" id="btn-logout" class="btn btn-ghost btn-block">Sign out of SSO</button>` +
        `</div>`
      : `<div class="home-user-card">` +
        `<div class="user-display-name">${escapeHtml(user.displayName)}</div>` +
        `<div class="user-email">${escapeHtml(user.email)}</div>` +
        `<div class="group-badges">${renderGroupBadges(user.groups)}</div>` +
        `</div>` +
        `<div class="stack-sm">` +
        `<a class="btn btn-primary btn-block" href="/account">Manage credentials</a>` +
        `<button type="button" id="btn-logout-access" class="btn btn-secondary btn-block">Sign out &amp; Clear Access Apps</button>` +
        `<button type="button" id="btn-logout" class="btn btn-ghost btn-block">Sign out</button>` +
        `</div>`
    : `<p class="panel-hint">Single sign-on powered by OIDC 1.0 (ES256 + PKCE S256), Passkeys, FIDO U2F security keys, TOTP, and temporary one-time codes.</p>` +
      `<div class="stack-sm">` +
      `<a class="btn btn-primary btn-block" href="/login">Sign in</a>` +
      `<a class="btn btn-secondary btn-block" href="/account">Manage credentials</a>` +
      `<a class="btn btn-ghost btn-block" href="/logout">Sign out / Clear Access session</a>` +
      `</div>`;

  const content =
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="home-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<h1 id="home-heading" class="card-title">${user ? (isUntrusted ? "Temporary session active" : "Session active") : "Identity Portal"}</h1>` +
    `<p class="card-subtitle">${user ? (isUntrusted ? "Signed in via one-time code on an untrusted device." : "You are authenticated with j7n Zero-Trust SSO.") : "BeyondCorp access gateway for j7n services."}</p>` +
    `</header>` +
    `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>` +
    bodySection +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "j7n Zero-Trust SSO",
    rootAttrs: {
      "data-page": "home",
      "data-csrf": props.csrfToken,
      "data-access-logout-url": props.accessLogoutUrl,
    },
    content,
    includeScript: Boolean(user && props.csrfToken),
  });
}

export function renderLogoutPage(props: LogoutPageProps): string {
  const user = props.user ?? null;
  const sessionBlock = user
    ? `<div class="home-user-card${user.isUntrusted ? " home-warning-card" : ""}">` +
      `<div class="cred-title-row">` +
      `<span class="user-display-name">${escapeHtml(user.displayName)}</span>` +
      (user.isUntrusted
        ? `<span class="badge badge-warning">Temporary OTC</span>`
        : `<span class="badge badge-success">Trusted MFA</span>`) +
      `</div>` +
      `<div class="user-email">${escapeHtml(user.email)}</div>` +
      `<div class="cred-dates"><span>Expires: ${escapeHtml(formatEpochIso(user.expiresAt))}</span></div>` +
      `</div>`
    : `<div class="home-user-card">` +
      `<div class="user-display-name">No active SSO session on this browser</div>` +
      `<p class="panel-hint">You can still clear any cached Cloudflare Access session across Cloudflare Access apps below.</p>` +
      `</div>`;

  const content =
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="logout-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<h1 id="logout-heading" class="card-title">Sign out</h1>` +
    `<p class="card-subtitle">Choose whether to sign out of SSO only or clear Cloudflare Access across Cloudflare Access apps as well.</p>` +
    `</header>` +
    `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>` +
    sessionBlock +
    `<div class="stack-sm">` +
    (props.accessLogoutUrl
      ? `<button type="button" id="btn-logout-access" class="btn btn-primary btn-block">Sign out everywhere (SSO + Cloudflare Access)</button>`
      : "") +
    `<button type="button" id="btn-logout" class="btn btn-secondary btn-block">Sign out of SSO only</button>` +
    `<a class="btn btn-ghost btn-block" href="/">Back to Home</a>` +
    `</div>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">Access tokens revoke within 20–30s</span>` +
    `<a class="footer-link" href="/login">Sign in</a>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Sign out · j7n Zero-Trust SSO",
    rootAttrs: {
      "data-page": "logout",
      "data-csrf": props.csrfToken,
      "data-access-logout-url": props.accessLogoutUrl,
    },
    content,
  });
}

export function renderResetPasswordPage(props: ResetPasswordPageProps): string {
  const errorBanner = props.error
    ? `<div class="alert alert-error" role="alert" id="global-alert">${escapeHtml(props.error)}</div>`
    : `<div class="alert alert-error hidden" role="alert" id="global-alert"></div>`;

  const expiresHtml = props.expiresAt
    ? `<div class="cred-dates"><span>Link expires: ${escapeHtml(formatEpochIso(props.expiresAt))}</span></div>`
    : "";

  const content =
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="reset-password-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<h1 id="reset-password-heading" class="card-title">Reset your password</h1>` +
    `<p class="card-subtitle">Choose a new password for your account. All previous sessions will be signed out.</p>` +
    `</header>` +
    `<div class="home-user-card">` +
    `<div class="user-display-name">${escapeHtml(props.displayName)}</div>` +
    `<div class="user-email">${escapeHtml(props.userEmail)}</div>` +
    expiresHtml +
    `</div>` +
    errorBanner +
    `<div class="alert alert-success hidden" role="status" id="flash-alert"></div>` +
    `<section id="reset-success-panel" class="device-decision-box alert-success hidden" role="status">` +
    `<h2 class="section-title">Password updated</h2>` +
    `<p class="panel-hint">Your password has been changed and all previous sessions have been signed out. Sign in with your new password and MFA factor to continue.</p>` +
    `<a class="btn btn-primary btn-block" href="/login">Continue to Sign in</a>` +
    `</section>` +
    `<div id="reset-form-section">` +
    `<form id="form-reset-password" class="stack-sm" novalidate>` +
    `<input type="hidden" name="username" value="${escapeHtml(props.userEmail)}" autocomplete="username">` +
    `<div class="field">` +
    `<label class="field-label" for="reset-new-password">New password</label>` +
    `<input id="reset-new-password" class="input" type="password" name="newPassword" autocomplete="new-password" minlength="12" maxlength="1024" placeholder="At least 12 characters" required>` +
    `</div>` +
    `<div class="field">` +
    `<label class="field-label" for="reset-confirm-password">Confirm new password</label>` +
    `<input id="reset-confirm-password" class="input" type="password" name="confirmPassword" autocomplete="new-password" minlength="12" maxlength="1024" placeholder="Repeat new password" required>` +
    `</div>` +
    `<button type="submit" id="btn-reset-password" class="btn btn-primary btn-block">Reset password</button>` +
    `</form>` +
    `</div>` +
    `<footer class="card-footer">` +
    `<span class="footer-meta">RP: ${escapeHtml(props.rpId)}</span>` +
    `<a class="footer-link" href="/login">Back to Sign in</a>` +
    `</footer>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: "Reset password · j7n Zero-Trust SSO",
    rootAttrs: {
      "data-page": "reset-password",
      "data-csrf": props.csrfToken,
      "data-rp-id": props.rpId,
    },
    content,
  });
}

export function renderErrorPage(opts: { status: number; title: string; message: string }): string {
  const safeStatus = Number.isFinite(opts.status) ? Math.trunc(opts.status) : 500;
  const content =
    `<main class="auth-center">` +
    `<section class="card auth-card" aria-labelledby="error-heading">` +
    `<header class="brand-header">` +
    `<div class="brand-row">${BRAND_MARK_SVG}<span class="brand-name">j7n Zero-Trust SSO</span></div>` +
    `<div class="error-status-badge">${escapeHtml(String(safeStatus))}</div>` +
    `<h1 id="error-heading" class="card-title">${escapeHtml(opts.title)}</h1>` +
    `</header>` +
    `<p class="panel-hint">${escapeHtml(opts.message)}</p>` +
    `<div class="row-actions">` +
    `<a class="btn btn-primary" href="/">Back to Home</a>` +
    `<a class="btn btn-ghost" href="/login">Sign in</a>` +
    `</div>` +
    `</section>` +
    `</main>`;

  return renderDocument({
    title: `${safeStatus} · ${opts.title}`,
    rootAttrs: {
      "data-page": "error",
    },
    content,
    includeScript: false,
  });
}

export const AUTH_STYLES_CSS = `/* j7n Zero-Trust SSO — CSP-safe BeyondCorp UI Styles */
:root {
  color-scheme: light dark;
  --bg: #f4f6f9;
  --bg-accent: radial-gradient(circle at 18% 12%, rgba(37, 99, 235, 0.08), transparent 46%),
               radial-gradient(circle at 86% 82%, rgba(15, 118, 110, 0.06), transparent 42%);
  --surface: #ffffff;
  --surface-subtle: #f8fafc;
  --border: #dfe5ee;
  --border-strong: #c5cfdc;
  --text: #0f172a;
  --text-muted: #475569;
  --text-soft: #64748b;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --primary-text: #ffffff;
  --accent-bg: #eff6ff;
  --accent-fg: #1d4ed8;
  --accent-border: #bfdbfe;
  --success-bg: #ecfdf5;
  --success-fg: #047857;
  --success-border: #a7f3d0;
  --warning-bg: #fffbeb;
  --warning-fg: #b45309;
  --warning-border: #fde68a;
  --danger: #dc2626;
  --danger-hover: #b91c1c;
  --danger-bg: #fef2f2;
  --danger-fg: #b91c1c;
  --danger-border: #fecaca;
  --info-bg: #f0f9ff;
  --info-fg: #0369a1;
  --info-border: #bae6fd;
  --shadow: 0 12px 32px rgba(15, 23, 42, 0.07), 0 1px 2px rgba(15, 23, 42, 0.05);
  --radius: 14px;
  --radius-sm: 9px;
  --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b1120;
    --bg-accent: radial-gradient(circle at 18% 12%, rgba(59, 130, 246, 0.16), transparent 46%),
                 radial-gradient(circle at 86% 82%, rgba(20, 184, 166, 0.1), transparent 42%);
    --surface: #111827;
    --surface-subtle: #161f32;
    --border: #243047;
    --border-strong: #33415c;
    --text: #f1f5f9;
    --text-muted: #cbd5e1;
    --text-soft: #94a3b8;
    --primary: #3b82f6;
    --primary-hover: #2563eb;
    --primary-text: #ffffff;
    --accent-bg: rgba(59, 130, 246, 0.15);
    --accent-fg: #93c5fd;
    --accent-border: rgba(59, 130, 246, 0.35);
    --success-bg: rgba(16, 185, 129, 0.14);
    --success-fg: #6ee7b7;
    --success-border: rgba(16, 185, 129, 0.34);
    --warning-bg: rgba(245, 158, 11, 0.14);
    --warning-fg: #fcd34d;
    --warning-border: rgba(245, 158, 11, 0.34);
    --danger: #ef4444;
    --danger-hover: #dc2626;
    --danger-bg: rgba(239, 68, 68, 0.14);
    --danger-fg: #fca5a5;
    --danger-border: rgba(239, 68, 68, 0.34);
    --info-bg: rgba(14, 165, 233, 0.14);
    --info-fg: #7dd3fc;
    --info-border: rgba(14, 165, 233, 0.34);
    --shadow: 0 18px 42px rgba(0, 0, 0, 0.45), 0 1px 0 rgba(255, 255, 255, 0.04) inset;
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
}

body {
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.5;
  color: var(--text);
  background-color: var(--bg);
  background-image: var(--bg-accent);
  background-attachment: fixed;
  -webkit-font-smoothing: antialiased;
}

.app-shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.hidden {
  display: none !important;
}

.auth-center {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 32px 16px;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 24px;
}

.auth-card {
  width: 100%;
  max-width: 440px;
  padding: 32px 28px;
}

.brand-header {
  margin-bottom: 20px;
}

.brand-row {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: var(--accent-fg);
  margin-bottom: 14px;
}

.brand-mark {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
}

.brand-name {
  font-size: 14px;
  font-weight: 600;
  letter-spacing: -0.01em;
  color: var(--text);
}

.card-title {
  margin: 0 0 6px;
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.025em;
  color: var(--text);
}

.card-subtitle {
  margin: 0;
  color: var(--text-muted);
  font-size: 14px;
}

.section-title {
  margin: 0 0 4px;
  font-size: 16px;
  font-weight: 650;
  letter-spacing: -0.015em;
  color: var(--text);
}

.panel-hint {
  margin: 0 0 14px;
  color: var(--text-muted);
  font-size: 13.5px;
}

.stack-sm {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  margin-top: 8px;
}

.tab-list {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 4px;
  padding: 4px;
  border-radius: 10px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  margin-bottom: 18px;
}

.tab-btn {
  appearance: none;
  border: 0;
  background: transparent;
  color: var(--text-muted);
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  padding: 8px 4px;
  border-radius: 7px;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 140ms ease, color 140ms ease, box-shadow 140ms ease;
}

.tab-btn:hover {
  color: var(--text);
}

.tab-btn.is-active {
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
}

.tab-btn:focus-visible,
.btn:focus-visible,
.input:focus-visible,
.footer-link:focus-visible {
  outline: 2px solid var(--primary);
  outline-offset: 2px;
}

.tab-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-muted);
}

.label-optional {
  font-weight: 400;
  color: var(--text-soft);
}

.input {
  width: 100%;
  appearance: none;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--surface);
  color: var(--text);
  font: inherit;
  font-size: 14.5px;
  padding: 10px 12px;
  transition: border-color 120ms ease, box-shadow 120ms ease;
}

.input:hover {
  border-color: var(--primary);
}

.input-mono {
  font-family: var(--font-mono);
  font-size: 13.5px;
  letter-spacing: 0.03em;
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  border-radius: var(--radius-sm);
  border: 1px solid transparent;
  padding: 10px 16px;
  font: inherit;
  font-size: 14px;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
  transition: background-color 130ms ease, border-color 130ms ease, opacity 130ms ease;
}

.btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.btn-block {
  width: 100%;
}

.btn-sm {
  padding: 6px 12px;
  font-size: 13px;
}

.btn-primary {
  background: var(--primary);
  color: var(--primary-text);
}

.btn-primary:hover:not(:disabled) {
  background: var(--primary-hover);
}

.btn-secondary {
  background: var(--surface-subtle);
  color: var(--text);
  border-color: var(--border-strong);
}

.btn-secondary:hover:not(:disabled) {
  border-color: var(--primary);
  color: var(--accent-fg);
}

.btn-ghost {
  background: transparent;
  color: var(--text-muted);
  border-color: var(--border);
}

.btn-ghost:hover:not(:disabled) {
  background: var(--surface-subtle);
  color: var(--text);
}

.btn-danger {
  background: var(--danger);
  color: #ffffff;
}

.btn-danger:hover:not(:disabled) {
  background: var(--danger-hover);
}

.btn-danger-ghost {
  background: transparent;
  color: var(--danger-fg);
  border-color: var(--danger-border);
}

.btn-danger-ghost:hover:not(:disabled) {
  background: var(--danger-bg);
}

.alert {
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  padding: 10px 13px;
  font-size: 13.5px;
  margin-bottom: 14px;
  word-break: break-word;
}

.alert-error {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger-border);
}

.alert-success {
  background: var(--success-bg);
  color: var(--success-fg);
  border-color: var(--success-border);
}

.alert-info {
  background: var(--info-bg);
  color: var(--info-fg);
  border-color: var(--info-border);
}

.alert-warning {
  background: var(--warning-bg);
  color: var(--warning-fg);
  border-color: var(--warning-border);
}

.stepup-box {
  border-top: 1px solid var(--border);
  padding-top: 18px;
  margin-top: 8px;
}

.segmented {
  display: inline-flex;
  gap: 6px;
  margin-bottom: 14px;
}

.segmented .btn.is-active {
  background: var(--accent-bg);
  color: var(--accent-fg);
  border-color: var(--accent-border);
}

.card-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 22px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-size: 12.5px;
  color: var(--text-soft);
}

.footer-link {
  color: var(--accent-fg);
  text-decoration: none;
  font-weight: 500;
}

.footer-link:hover {
  text-decoration: underline;
}

.portal-header {
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}

.portal-header-inner {
  max-width: 1040px;
  margin: 0 auto;
  padding: 14px 20px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}

.portal-header .brand-row {
  margin-bottom: 0;
}

.user-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.user-text {
  text-align: right;
}

.user-display-name {
  font-size: 14px;
  font-weight: 650;
  color: var(--text);
}

.user-email {
  font-size: 12.5px;
  color: var(--text-soft);
}

.group-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}

.badge-group,
.badge-accent {
  background: var(--accent-bg);
  color: var(--accent-fg);
  border-color: var(--accent-border);
}

.badge-success {
  background: var(--success-bg);
  color: var(--success-fg);
  border-color: var(--success-border);
}

.badge-warning {
  background: var(--warning-bg);
  color: var(--warning-fg);
  border-color: var(--warning-border);
}

.badge-neutral {
  background: var(--surface-subtle);
  color: var(--text-muted);
  border-color: var(--border-strong);
}

.badge-muted {
  background: var(--surface-subtle);
  color: var(--text-soft);
  border-color: var(--border);
}

.badge-danger {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger-border);
}

.section-subtitle {
  margin: 0 0 10px;
  font-size: 14px;
  font-weight: 650;
  color: var(--text);
}

.footer-links {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.otc-form-row {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr) minmax(0, 1fr);
  gap: 12px;
}

.otc-output {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 18px;
  margin-top: 16px;
  padding: 16px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--warning-border);
  background: var(--warning-bg);
}

.otc-qr-wrap {
  width: 180px;
  max-width: 100%;
  padding: 8px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: #ffffff;
  flex-shrink: 0;
}

.otc-qr-wrap svg {
  display: block;
  width: 100%;
  height: auto;
}

.otc-output .totp-details {
  flex: 1;
  min-width: 240px;
}

.otc-code-display {
  font-size: 18px;
  font-weight: 700;
  letter-spacing: 0.12em;
}

.otc-history {
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}

.home-warning-card {
  border-color: var(--warning-border);
  background: var(--warning-bg);
}

.portal-main {
  width: 100%;
  max-width: 1040px;
  margin: 0 auto;
  padding: 28px 20px 48px;
}

.page-intro {
  margin-bottom: 22px;
}

.page-title {
  margin: 0 0 4px;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.025em;
}

.page-subtitle {
  margin: 0;
  color: var(--text-muted);
  font-size: 14.5px;
}

.portal-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
  margin-bottom: 18px;
}

.card-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 14px;
}

.recovery-card {
  margin-bottom: 18px;
  border-color: var(--warning-border);
  background: var(--warning-bg);
}

.recovery-grid {
  list-style: none;
  margin: 0 0 14px;
  padding: 0;
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 8px;
}

.recovery-code {
  font-family: var(--font-mono);
  font-size: 13.5px;
  font-weight: 600;
  text-align: center;
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  user-select: all;
}

.totp-setup {
  display: flex;
  flex-direction: column;
  gap: 14px;
  margin-top: 8px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
}

.totp-qr-wrap {
  align-self: center;
  width: 210px;
  max-width: 100%;
  padding: 10px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: #ffffff;
}

.totp-qr-wrap svg {
  display: block;
  width: 100%;
  height: auto;
}

.copy-row {
  display: flex;
  gap: 8px;
  align-items: center;
}

.uri-preview {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent-fg);
  padding: 7px 10px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-subtle);
  text-decoration: none;
}

.uri-preview:hover {
  text-decoration: underline;
}

.creds-card {
  margin-top: 4px;
  margin-bottom: 18px;
}

.ssh-form-row {
  display: grid;
  grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr);
  gap: 12px;
}

.textarea-ssh {
  resize: vertical;
  min-height: 76px;
  line-height: 1.45;
  word-break: break-all;
}

.ssh-cert-output {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 16px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}

.ssh-cert-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.device-client-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  margin-bottom: 16px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-subtle);
}

.device-client-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.device-client-name {
  font-size: 15px;
  font-weight: 650;
  color: var(--text);
}

.scope-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.device-code-input {
  text-align: center;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  padding: 12px;
}

.device-actions {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  margin-top: 4px;
}

.device-decision-box {
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  padding: 16px;
  margin-bottom: 12px;
}

.device-decision-box .panel-hint {
  margin-bottom: 12px;
}

.cred-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cred-item {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-subtle);
}

.cred-meta {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.cred-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cred-name {
  font-weight: 600;
  color: var(--text);
  word-break: break-word;
}

.cred-dates {
  font-size: 12.5px;
  color: var(--text-soft);
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.cred-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.empty-state {
  margin: 4px 0 0;
  color: var(--text-soft);
  font-size: 14px;
}

.home-user-card {
  padding: 14px;
  margin-bottom: 16px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--surface-subtle);
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.home-user-card .group-badges {
  margin-top: 6px;
}

.error-status-badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 700;
  background: var(--danger-bg);
  color: var(--danger-fg);
  border: 1px solid var(--danger-border);
  margin-bottom: 10px;
}

.ssh-agent-meta {
  flex: 1 1 320px;
}

.ssh-agent-install-box {
  margin-bottom: 16px;
}

.ssh-agent-edit-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin-top: 8px;
}

@media (max-width: 780px) {
  .portal-grid,
  .ssh-form-row,
  .otc-form-row,
  .ssh-agent-edit-grid {
    grid-template-columns: 1fr;
  }
  .user-text {
    text-align: left;
  }
  .auth-card {
    padding: 26px 20px;
  }
}

@media (max-width: 480px) {
  .tab-list {
    grid-template-columns: repeat(2, 1fr);
  }
}
`;

export const AUTH_CLIENT_JS = `(() => {
  "use strict";

  const root = document.getElementById("app-root");
  if (!root) return;

  const page = root.getAttribute("data-page") || "";
  const csrfToken = root.getAttribute("data-csrf") || "";
  const authorizeQuery = root.getAttribute("data-authorize-query") || "";
  const returnTo = root.getAttribute("data-return-to") || "";
  const accessLogoutUrl = root.getAttribute("data-access-logout-url") || "";

  const globalAlert = document.getElementById("global-alert");
  const flashAlert = document.getElementById("flash-alert");
  const statusBanner = document.getElementById("status-banner");

  function setBanner(el, message) {
    if (!el) return;
    if (!message) {
      el.textContent = "";
      el.classList.add("hidden");
      return;
    }
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function showError(message, err) {
    setBanner(flashAlert, "");
    setBanner(statusBanner, "");
    setBanner(globalAlert, message);
    if (globalAlert && err && typeof err.reauthUrl === "string" && err.reauthUrl.startsWith("/")) {
      const link = document.createElement("a");
      link.href = err.reauthUrl;
      link.className = "footer-link";
      link.textContent = " Sign in again";
      globalAlert.appendChild(link);
    }
  }

  function showSuccess(message) {
    setBanner(globalAlert, "");
    setBanner(statusBanner, "");
    setBanner(flashAlert, message);
  }

  function showStatus(message) {
    setBanner(globalAlert, "");
    setBanner(statusBanner, message);
  }

  function clearAlerts() {
    setBanner(globalAlert, "");
    setBanner(flashAlert, "");
    setBanner(statusBanner, "");
  }

  function safeRedirect(target) {
    if (typeof target !== "string" || !target.trim()) {
      return "/account";
    }
    const trimmed = target.trim();
    if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
      return trimmed;
    }
    try {
      const parsed = new URL(trimmed, window.location.origin);
      if (parsed.origin === window.location.origin) {
        return parsed.toString();
      }
      if (accessLogoutUrl) {
        const allowedLogout = new URL(accessLogoutUrl);
        if (parsed.origin === allowedLogout.origin && parsed.pathname === allowedLogout.pathname) {
          return parsed.toString();
        }
      }
    } catch {
      // Fallback below
    }
    return "/account";
  }

  function base64urlToBuffer(input) {
    if (typeof input !== "string" || !input.length) {
      return new ArrayBuffer(0);
    }
    let normalized = input.replace(/\\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    const remainder = normalized.length % 4;
    if (remainder === 2) {
      normalized += "==";
    } else if (remainder === 3) {
      normalized += "=";
    } else if (remainder === 1) {
      throw new Error("Invalid base64url string length");
    }
    const binary = window.atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufferToBase64url(buffer) {
    if (!buffer) return "";
    const bytes = buffer instanceof ArrayBuffer
      ? new Uint8Array(buffer)
      : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }

  function prepareRequestOptions(rawOptions) {
    const opts = Object.assign({}, rawOptions);
    if (typeof opts.challenge === "string") {
      opts.challenge = base64urlToBuffer(opts.challenge);
    }
    if (Array.isArray(opts.allowCredentials)) {
      opts.allowCredentials = opts.allowCredentials.map((item) => {
        const entry = Object.assign({}, item);
        if (typeof entry.id === "string") {
          entry.id = base64urlToBuffer(entry.id);
        }
        return entry;
      });
    }
    return opts;
  }

  function prepareCreationOptions(rawOptions) {
    const opts = Object.assign({}, rawOptions);
    if (typeof opts.challenge === "string") {
      opts.challenge = base64urlToBuffer(opts.challenge);
    }
    if (opts.user && typeof opts.user === "object") {
      opts.user = Object.assign({}, opts.user);
      if (typeof opts.user.id === "string") {
        opts.user.id = base64urlToBuffer(opts.user.id);
      }
    }
    if (Array.isArray(opts.excludeCredentials)) {
      opts.excludeCredentials = opts.excludeCredentials.map((item) => {
        const entry = Object.assign({}, item);
        if (typeof entry.id === "string") {
          entry.id = base64urlToBuffer(entry.id);
        }
        return entry;
      });
    }
    return opts;
  }

  function serializeAssertion(cred) {
    const resp = cred.response;
    const out = {
      id: cred.id,
      rawId: bufferToBase64url(cred.rawId),
      type: cred.type,
      clientExtensionResults: typeof cred.getClientExtensionResults === "function"
        ? cred.getClientExtensionResults()
        : {},
      response: {
        authenticatorData: bufferToBase64url(resp.authenticatorData),
        clientDataJSON: bufferToBase64url(resp.clientDataJSON),
        signature: bufferToBase64url(resp.signature),
      },
    };
    if (cred.authenticatorAttachment) {
      out.authenticatorAttachment = cred.authenticatorAttachment;
    }
    if (resp.userHandle && resp.userHandle.byteLength > 0) {
      out.response.userHandle = bufferToBase64url(resp.userHandle);
    }
    return out;
  }

  function serializeAttestation(cred) {
    const resp = cred.response;
    const out = {
      id: cred.id,
      rawId: bufferToBase64url(cred.rawId),
      type: cred.type,
      clientExtensionResults: typeof cred.getClientExtensionResults === "function"
        ? cred.getClientExtensionResults()
        : {},
      response: {
        attestationObject: bufferToBase64url(resp.attestationObject),
        clientDataJSON: bufferToBase64url(resp.clientDataJSON),
      },
    };
    if (cred.authenticatorAttachment) {
      out.authenticatorAttachment = cred.authenticatorAttachment;
    }
    if (typeof resp.getTransports === "function") {
      out.response.transports = resp.getTransports();
    }
    return out;
  }

  async function apiPost(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });

    const contentType = res.headers.get("content-type") || "";
    let data = {};
    if (contentType.includes("application/json")) {
      data = await res.json();
    } else if (!res.ok) {
      const text = await res.text();
      data = { error: text || ("Request failed (" + res.status + ")") };
    }
    if (!res.ok) {
      const msg = (data && (data.error || data.message)) || ("Request failed (" + res.status + ")");
      const err = new Error(msg);
      err.status = res.status;
      err.payload = data;
      if (res.status === 403 && data && typeof data.reauthUrl === "string") {
        err.reauthUrl = safeRedirect(data.reauthUrl);
      }
      throw err;
    }
    return data;
  }

  function setBusy(btn, busy, label) {
    if (!btn) return;
    if (busy) {
      if (!btn.dataset.origLabel) {
        btn.dataset.origLabel = btn.textContent || "";
      }
      btn.disabled = true;
      if (label) btn.textContent = label;
    } else {
      btn.disabled = false;
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
    }
  }

  function formatWebAuthnError(err) {
    if (!err) return "Authentication failed.";
    if (err.name === "NotAllowedError") {
      return "Verification was cancelled or timed out. Please try again.";
    }
    if (err.name === "InvalidStateError") {
      return "This authenticator is already registered for your account.";
    }
    if (err.name === "SecurityError") {
      return "Security error: verify you are accessing this site over HTTPS.";
    }
    if (err.name === "AbortError") {
      return "";
    }
    return err.message || "Authentication failed.";
  }

  function copyText(text, btn) {
    if (!text) return;
    const done = () => {
      if (!btn) return;
      const orig = btn.textContent || "Copy";
      btn.textContent = "Copied";
      window.setTimeout(() => {
        btn.textContent = orig;
      }, 1600);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(done).catch(() => {
        showError("Could not copy to clipboard.");
      });
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "readonly");
    ta.className = "hidden";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      done();
    } catch {
      showError("Could not copy to clipboard.");
    } finally {
      document.body.removeChild(ta);
    }
  }

  function bindLogoutButton() {
    const wire = (id, includeAccess, busyLabel) => {
      const btn = document.getElementById(id);
      if (!btn) return;
      btn.addEventListener("click", async () => {
        setBusy(btn, true, busyLabel);
        try {
          const res = await fetch("/logout", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
              "X-CSRF-Token": csrfToken,
            },
            body: JSON.stringify({ includeAccess }),
          });
          if (res.redirected && res.url) {
            window.location.assign(safeRedirect(res.url));
            return;
          }
          const ct = res.headers.get("content-type") || "";
          if (ct.includes("application/json")) {
            const data = await res.json();
            if (!res.ok) {
              throw new Error((data && data.error) || "Could not sign out.");
            }
            window.location.assign(safeRedirect(data.redirectTo || "/"));
            return;
          }
          window.location.assign(includeAccess && accessLogoutUrl ? safeRedirect(accessLogoutUrl) : "/login?logged_out=1");
        } catch (err) {
          setBusy(btn, false);
          showError(err && err.message ? err.message : "Could not sign out.");
        }
      });
    };
    wire("btn-logout", false, "Signing out...");
    wire("btn-logout-access", true, "Clearing sessions...");
  }

  function renderSanitizedSvg(container, svgMarkup) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    if (typeof svgMarkup !== "string" || !svgMarkup.trim()) return;
    const parser = new DOMParser();
    const doc = parser.parseFromString(svgMarkup, "image/svg+xml");
    const rootSvg = doc.documentElement;
    if (!rootSvg || rootSvg.nodeName.toLowerCase() !== "svg") return;

    const allowedTags = new Set(["svg", "rect", "path", "g"]);
    const allowedAttrs = new Set([
      "xmlns",
      "viewBox",
      "width",
      "height",
      "role",
      "aria-label",
      "shape-rendering",
      "fill",
      "d",
      "x",
      "y",
      "rx",
      "stroke",
      "stroke-width",
    ]);

    function cloneSafe(node) {
      if (node.nodeType !== 1) return null;
      const tag = node.nodeName.toLowerCase();
      if (!allowedTags.has(tag)) return null;
      const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
      for (const attr of Array.from(node.attributes)) {
        if (allowedAttrs.has(attr.name)) {
          el.setAttribute(attr.name, attr.value);
        }
      }
      for (const child of Array.from(node.childNodes)) {
        const cleanChild = cloneSafe(child);
        if (cleanChild) el.appendChild(cleanChild);
      }
      return el;
    }

    const cleanSvg = cloneSafe(rootSvg);
    if (cleanSvg) {
      container.appendChild(cleanSvg);
    }
  }

  function initLoginPage() {
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    const panels = {
      passkey: document.getElementById("panel-passkey"),
      u2f: document.getElementById("panel-u2f"),
      totp: document.getElementById("panel-totp"),
      otc: document.getElementById("panel-otc"),
    };
    const loginMethodsContainer = document.getElementById("login-methods-container");
    const stepUpContainer = document.getElementById("stepup-container");
    const stepUpTabs = document.getElementById("stepup-method-tabs");
    const stepUpForm = document.getElementById("form-stepup");
    const stepUpLabel = document.getElementById("stepup-input-label");
    const stepUpInput = document.getElementById("stepup-input");
    const stepUpSubmit = document.getElementById("btn-stepup-submit");
    const stepUpCancel = document.getElementById("btn-stepup-cancel");

    let conditionalAbort = null;
    let activeStepUpToken = "";
    let activeStepUpMethod = "password";

    function abortConditional() {
      if (conditionalAbort) {
        conditionalAbort.abort();
        conditionalAbort = null;
      }
    }

    function activateTab(tabName) {
      abortConditional();
      clearAlerts();
      for (const btn of tabBtns) {
        const isTarget = btn.getAttribute("data-tab") === tabName;
        btn.classList.toggle("is-active", isTarget);
        btn.setAttribute("aria-selected", isTarget ? "true" : "false");
        btn.setAttribute("tabindex", isTarget ? "0" : "-1");
      }
      Object.keys(panels).forEach((key) => {
        const panel = panels[key];
        if (panel) panel.classList.toggle("hidden", key !== tabName);
      });
    }

    tabBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        if (target) activateTab(target);
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
          ev.preventDefault();
          const dir = ev.key === "ArrowRight" ? 1 : -1;
          const next = tabBtns[(idx + dir + tabBtns.length) % tabBtns.length];
          const target = next.getAttribute("data-tab");
          if (target) {
            activateTab(target);
            next.focus();
          }
        }
      });
    });

    function selectStepUpMethod(method) {
      activeStepUpMethod = method;
      if (stepUpTabs) {
        Array.from(stepUpTabs.querySelectorAll("button")).forEach((b) => {
          b.classList.toggle("is-active", b.getAttribute("data-method") === method);
        });
      }
      if (stepUpInput && stepUpLabel) {
        stepUpInput.value = "";
        if (method === "totp") {
          stepUpLabel.textContent = "6-digit authenticator or recovery code";
          stepUpInput.type = "text";
          stepUpInput.setAttribute("autocomplete", "one-time-code");
          stepUpInput.placeholder = "123456 or XXXX-XXXX-XXXX";
          stepUpInput.classList.add("input-mono");
        } else {
          stepUpLabel.textContent = "Password";
          stepUpInput.type = "password";
          stepUpInput.setAttribute("autocomplete", "current-password");
          stepUpInput.placeholder = "Enter your password";
          stepUpInput.classList.remove("input-mono");
        }
        stepUpInput.focus();
      }
    }

    function openStepUp(token, methods) {
      abortConditional();
      activeStepUpToken = token;
      const list = Array.isArray(methods) && methods.length ? methods : ["password", "totp"];
      if (stepUpTabs) {
        while (stepUpTabs.firstChild) stepUpTabs.removeChild(stepUpTabs.firstChild);
        if (list.length > 1) {
          stepUpTabs.classList.remove("hidden");
          list.forEach((method) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "btn btn-ghost btn-sm";
            btn.setAttribute("data-method", method);
            btn.textContent = method === "totp" ? "Authenticator code" : "Password";
            btn.addEventListener("click", () => selectStepUpMethod(method));
            stepUpTabs.appendChild(btn);
          });
        } else {
          stepUpTabs.classList.add("hidden");
        }
      }
      if (loginMethodsContainer) loginMethodsContainer.classList.add("hidden");
      if (stepUpContainer) stepUpContainer.classList.remove("hidden");
      selectStepUpMethod(list[0]);
    }

    if (stepUpCancel) {
      stepUpCancel.addEventListener("click", () => {
        activeStepUpToken = "";
        if (stepUpContainer) stepUpContainer.classList.add("hidden");
        if (loginMethodsContainer) loginMethodsContainer.classList.remove("hidden");
        clearAlerts();
      });
    }

    if (stepUpForm) {
      stepUpForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearAlerts();
        const value = stepUpInput ? stepUpInput.value.trim() : "";
        if (!value) {
          showError(activeStepUpMethod === "totp" ? "Enter your verification code." : "Enter your password.");
          return;
        }
        setBusy(stepUpSubmit, true, "Verifying...");
        try {
          const payload = {
            stepUpToken: activeStepUpToken,
            method: activeStepUpMethod,
            authorizeQuery,
            returnTo: returnTo || undefined,
          };
          if (activeStepUpMethod === "totp") {
            payload.code = value;
          } else {
            payload.password = value;
          }
          const result = await apiPost("/api/auth/stepup/verify", payload);
          window.location.assign(safeRedirect(result.redirectTo));
        } catch (err) {
          setBusy(stepUpSubmit, false);
          showError(err && err.message ? err.message : "Step-up verification failed.");
        }
      });
    }

    async function handleAuthResult(result) {
      if (result && result.stepUpRequired && result.stepUpToken) {
        openStepUp(result.stepUpToken, result.methods);
        return;
      }
      window.location.assign(safeRedirect(result && result.redirectTo));
    }

    const passkeyBtn = document.getElementById("btn-passkey-signin");
    if (passkeyBtn) {
      passkeyBtn.addEventListener("click", async () => {
        abortConditional();
        clearAlerts();
        if (!window.PublicKeyCredential || !navigator.credentials) {
          showError("This browser does not support WebAuthn passkeys. Try Security Key or Authenticator.");
          return;
        }
        setBusy(passkeyBtn, true, "Waiting for passkey...");
        try {
          const start = await apiPost("/api/auth/passkey/options", { authorizeQuery });
          const cred = await navigator.credentials.get({
            publicKey: prepareRequestOptions(start.options),
          });
          if (!cred) {
            throw new Error("No passkey credential returned.");
          }
          showStatus("Verifying passkey...");
          const result = await apiPost("/api/auth/passkey/verify", {
            challengeId: start.challengeId,
            credential: serializeAssertion(cred),
            authorizeQuery,
            returnTo: returnTo || undefined,
          });
          await handleAuthResult(result);
        } catch (err) {
          setBusy(passkeyBtn, false);
          const msg = formatWebAuthnError(err);
          if (msg) showError(msg);
        }
      });
    }

    async function startConditionalMediation() {
      if (
        !window.PublicKeyCredential ||
        typeof window.PublicKeyCredential.isConditionalMediationAvailable !== "function"
      ) {
        return;
      }
      try {
        const available = await window.PublicKeyCredential.isConditionalMediationAvailable();
        if (!available) return;
        const start = await apiPost("/api/auth/passkey/options", { authorizeQuery });
        conditionalAbort = new AbortController();
        const cred = await navigator.credentials.get({
          publicKey: prepareRequestOptions(start.options),
          mediation: "conditional",
          signal: conditionalAbort.signal,
        });
        if (!cred) return;
        showStatus("Verifying passkey...");
        const result = await apiPost("/api/auth/passkey/verify", {
          challengeId: start.challengeId,
          credential: serializeAssertion(cred),
          authorizeQuery,
          returnTo: returnTo || undefined,
        });
        await handleAuthResult(result);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        // Silently ignore background conditional mediation unavailability.
      } finally {
        conditionalAbort = null;
      }
    }

    startConditionalMediation();

    const u2fForm = document.getElementById("form-u2f");
    const u2fBtn = document.getElementById("btn-u2f-signin");
    if (u2fForm) {
      u2fForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        abortConditional();
        clearAlerts();
        if (!window.PublicKeyCredential || !navigator.credentials) {
          showError("This browser does not support WebAuthn security keys.");
          return;
        }
        const idInput = document.getElementById("u2f-identifier");
        const pwInput = document.getElementById("u2f-password");
        const identifier = idInput ? idInput.value.trim() : "";
        const password = pwInput ? pwInput.value : "";
        if (!identifier || !password) {
          showError("Enter your email or username and password. Use the Passkey tab for passwordless sign-in.");
          if (!identifier && idInput) idInput.focus();
          else if (pwInput) pwInput.focus();
          return;
        }
        setBusy(u2fBtn, true, "Preparing security key...");
        try {
          const start = await apiPost("/api/auth/u2f/options", { identifier, password });
          const pkOpts = prepareRequestOptions(start.options);
          pkOpts.userVerification = pkOpts.userVerification || "discouraged";
          setBusy(u2fBtn, true, "Touch your security key...");
          const cred = await navigator.credentials.get({ publicKey: pkOpts });
          if (!cred) {
            throw new Error("No security key assertion returned.");
          }
          showStatus("Verifying security key...");
          const result = await apiPost("/api/auth/u2f/verify", {
            identifier,
            password,
            challengeId: start.challengeId,
            credential: serializeAssertion(cred),
            authorizeQuery,
            returnTo: returnTo || undefined,
          });
          await handleAuthResult(result);
        } catch (err) {
          setBusy(u2fBtn, false);
          const msg = formatWebAuthnError(err);
          if (msg) showError(msg);
        }
      });
    }

    const totpForm = document.getElementById("form-totp");
    const totpBtn = document.getElementById("btn-totp-signin");
    if (totpForm) {
      totpForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        abortConditional();
        clearAlerts();
        const idInput = document.getElementById("totp-identifier");
        const pwInput = document.getElementById("totp-password");
        const codeInput = document.getElementById("totp-code");
        const identifier = idInput ? idInput.value.trim() : "";
        const password = pwInput ? pwInput.value : "";
        const code = codeInput ? codeInput.value.trim() : "";
        if (!identifier || !password || !code) {
          showError("Enter your identifier, password, and authenticator or recovery code.");
          return;
        }
        setBusy(totpBtn, true, "Verifying...");
        try {
          const result = await apiPost("/api/auth/totp/verify", {
            identifier,
            password,
            code,
            authorizeQuery,
            returnTo: returnTo || undefined,
          });
          await handleAuthResult(result);
        } catch (err) {
          setBusy(totpBtn, false);
          showError(err && err.message ? err.message : "Invalid credentials or verification code.");
        }
      });
    }

    const otcForm = document.getElementById("form-otc");
    const otcInput = document.getElementById("otc-code");
    const otcBtn = document.getElementById("btn-otc-signin");
    if (otcForm) {
      otcForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        abortConditional();
        clearAlerts();
        const code = otcInput ? otcInput.value.trim().toUpperCase() : "";
        if (!code) {
          showError("Enter the 12-character one-time code from your trusted device.");
          if (otcInput) otcInput.focus();
          return;
        }
        setBusy(otcBtn, true, "Verifying...");
        try {
          const result = await apiPost("/api/auth/otc/verify", {
            code,
            authorizeQuery,
            returnTo: returnTo || undefined,
          });
          await handleAuthResult(result);
        } catch (err) {
          setBusy(otcBtn, false);
          showError(err && err.message ? err.message : "Invalid or expired one-time code.");
        }
      });
    }

    try {
      const sp = new URLSearchParams(window.location.search);
      const hash = window.location.hash || "";
      const hashMatch = /^#otc=([^&]+)$/.exec(hash);
      if (sp.get("tab") === "otc" || hashMatch) {
        activateTab("otc");
        if (hashMatch && hashMatch[1] && otcInput) {
          otcInput.value = decodeURIComponent(hashMatch[1]).toUpperCase();
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        }
      }
    } catch {
      // Ignore malformed URL hash/params.
    }
  }

  function initEnrollPage() {
    let hasPassword = root.getAttribute("data-has-password") === "true";

    function currentRecoveryCodes() {
      const list = document.getElementById("recovery-codes-list");
      if (!list) return [];
      return Array.from(list.querySelectorAll(".recovery-code")).map((el) => (el.textContent || "").trim()).filter(Boolean);
    }

    function showRecoveryCodes(codes) {
      const panel = document.getElementById("recovery-codes-panel");
      const list = document.getElementById("recovery-codes-list");
      if (!panel || !list) return;
      while (list.firstChild) list.removeChild(list.firstChild);
      codes.forEach((code) => {
        const li = document.createElement("li");
        li.className = "recovery-code";
        li.textContent = code;
        list.appendChild(li);
      });
      panel.classList.remove("hidden");
      panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    const copyRecoveryBtn = document.getElementById("btn-copy-recovery");
    if (copyRecoveryBtn) {
      copyRecoveryBtn.addEventListener("click", () => {
        const codes = currentRecoveryCodes();
        if (codes.length) copyText(codes.join("\\n"), copyRecoveryBtn);
      });
    }

    const downloadRecoveryBtn = document.getElementById("btn-download-recovery");
    if (downloadRecoveryBtn) {
      downloadRecoveryBtn.addEventListener("click", () => {
        const codes = currentRecoveryCodes();
        if (!codes.length) return;
        const body = [
          "j7n Zero-Trust SSO Recovery Codes",
          "Each code can be used once to sign in if you lose your authenticator.",
          "",
          ...codes,
          "",
        ].join("\\n");
        const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "j7n-sso-recovery-codes.txt";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }

    function appendCredentialRow(cred) {
      const list = document.getElementById("credentials-list");
      const empty = document.getElementById("creds-empty");
      if (!list || !cred || !cred.id) return;
      if (empty) empty.classList.add("hidden");

      const li = document.createElement("li");
      li.className = "cred-item";
      li.setAttribute("data-credential-id", cred.id);

      const meta = document.createElement("div");
      meta.className = "cred-meta";

      const titleRow = document.createElement("div");
      titleRow.className = "cred-title-row";
      const nameSpan = document.createElement("span");
      nameSpan.className = "cred-name";
      nameSpan.textContent = cred.name || "Registered credential";
      const badge = document.createElement("span");
      badge.className = "badge " + (cred.kind === "passkey" ? "badge-accent" : "badge-neutral");
      badge.textContent = cred.kind === "passkey" ? "Passkey" : "Security Key (U2F)";
      titleRow.appendChild(nameSpan);
      titleRow.appendChild(badge);

      const dates = document.createElement("div");
      dates.className = "cred-dates";
      const added = document.createElement("span");
      added.textContent = "Added: " + (cred.createdAt || "Just now");
      const sep = document.createElement("span");
      sep.className = "dot-sep";
      sep.setAttribute("aria-hidden", "true");
      sep.textContent = "·";
      const used = document.createElement("span");
      used.textContent = "Last used: " + (cred.lastUsedAt || "Never");
      dates.appendChild(added);
      dates.appendChild(sep);
      dates.appendChild(used);

      meta.appendChild(titleRow);
      meta.appendChild(dates);

      const actions = document.createElement("div");
      actions.className = "cred-actions";

      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-danger-ghost btn-sm";
      revokeBtn.setAttribute("data-action", "revoke-cred");
      revokeBtn.setAttribute("data-credential-id", cred.id);
      revokeBtn.textContent = "Revoke";

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn btn-danger btn-sm hidden";
      confirmBtn.setAttribute("data-action", "confirm-revoke-cred");
      confirmBtn.setAttribute("data-credential-id", cred.id);
      confirmBtn.textContent = "Confirm";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn btn-ghost btn-sm hidden";
      cancelBtn.setAttribute("data-action", "cancel-revoke-cred");
      cancelBtn.setAttribute("data-credential-id", cred.id);
      cancelBtn.textContent = "Cancel";

      actions.appendChild(revokeBtn);
      actions.appendChild(confirmBtn);
      actions.appendChild(cancelBtn);

      li.appendChild(meta);
      li.appendChild(actions);
      list.insertBefore(li, list.firstChild);
    }

    const pwForm = document.getElementById("form-password");
    const pwBtn = document.getElementById("btn-save-password");
    if (pwForm) {
      pwForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearAlerts();
        const curInput = document.getElementById("current-password");
        const newInput = document.getElementById("new-password");
        const confirmInput = document.getElementById("confirm-password");
        const currentPassword = curInput ? curInput.value : "";
        const newPassword = newInput ? newInput.value : "";
        const confirmPassword = confirmInput ? confirmInput.value : "";

        if (newPassword.length < 12) {
          showError("Password must be at least 12 characters.");
          if (newInput) newInput.focus();
          return;
        }
        if (newPassword !== confirmPassword) {
          showError("New passwords do not match.");
          if (confirmInput) confirmInput.focus();
          return;
        }
        if (hasPassword && !currentPassword) {
          showError("Enter your current password to change it.");
          if (curInput) curInput.focus();
          return;
        }

        const payload = { newPassword };
        if (currentPassword) payload.currentPassword = currentPassword;

        setBusy(pwBtn, true, "Saving...");
        try {
          await apiPost("/api/account/password", payload);
          hasPassword = true;
          root.setAttribute("data-has-password", "true");
          const curGroup = document.getElementById("current-password-group");
          if (curGroup) curGroup.classList.remove("hidden");
          const badge = document.getElementById("badge-password-status");
          if (badge) {
            badge.className = "badge badge-success";
            badge.textContent = "Set";
          }
          if (curInput) curInput.value = "";
          if (newInput) newInput.value = "";
          if (confirmInput) confirmInput.value = "";
          showSuccess("Password updated successfully.");
        } catch (err) {
          showError(err && err.message ? err.message : "Could not update password.");
        } finally {
          setBusy(pwBtn, false);
        }
      });
    }

    async function registerWebAuthn(kind, nameInputId, btnId) {
      clearAlerts();
      if (!window.PublicKeyCredential || !navigator.credentials) {
        showError("This browser does not support WebAuthn registration.");
        return;
      }
      const nameInput = document.getElementById(nameInputId);
      const btn = document.getElementById(btnId);
      const name = nameInput ? nameInput.value.trim() : "";
      if (!name) {
        showError(kind === "passkey" ? "Enter a name for this passkey." : "Enter a label for this security key.");
        if (nameInput) nameInput.focus();
        return;
      }
      setBusy(btn, true, kind === "passkey" ? "Follow browser prompt..." : "Touch your security key...");
      try {
        const start = await apiPost("/api/account/webauthn/register/options", { kind, name });
        const cred = await navigator.credentials.create({
          publicKey: prepareCreationOptions(start.options),
        });
        if (!cred) {
          throw new Error("Credential registration cancelled.");
        }
        const verified = await apiPost("/api/account/webauthn/register/verify", {
          challengeId: start.challengeId,
          kind,
          name,
          credential: serializeAttestation(cred),
        });
        if (nameInput) nameInput.value = "";
        if (verified && verified.credential && verified.credential.id) {
          appendCredentialRow(verified.credential);
        } else {
          appendCredentialRow({
            id: cred.id,
            kind,
            name,
            createdAt: "Just now",
            lastUsedAt: "Never",
          });
        }
        showSuccess((kind === "passkey" ? "Passkey" : "Security key") + " registered successfully.");
      } catch (err) {
        const msg = formatWebAuthnError(err);
        if (msg) showError(msg, err);
      } finally {
        setBusy(btn, false);
      }
    }

    const passkeyRegForm = document.getElementById("form-register-passkey");
    if (passkeyRegForm) {
      passkeyRegForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        registerWebAuthn("passkey", "passkey-name", "btn-register-passkey");
      });
    }

    const u2fRegForm = document.getElementById("form-register-u2f");
    if (u2fRegForm) {
      u2fRegForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        registerWebAuthn("u2f", "u2f-name", "btn-register-u2f");
      });
    }

    const totpBeginBtn = document.getElementById("btn-totp-begin");
    const totpSetupPanel = document.getElementById("totp-setup-panel");
    const totpQrContainer = document.getElementById("totp-qr-container");
    const totpSecretInput = document.getElementById("totp-secret-value");
    const totpOtpauthLink = document.getElementById("totp-otpauth-link");
    const copyTotpSecretBtn = document.getElementById("btn-copy-totp-secret");
    const copyTotpUriBtn = document.getElementById("btn-copy-totp-uri");
    const totpConfirmForm = document.getElementById("form-totp-confirm");
    const totpConfirmBtn = document.getElementById("btn-totp-confirm");

    if (totpBeginBtn) {
      totpBeginBtn.addEventListener("click", async () => {
        clearAlerts();
        setBusy(totpBeginBtn, true, "Generating secret...");
        try {
          const data = await apiPost("/api/account/totp/begin", {});
          if (totpQrContainer) renderSanitizedSvg(totpQrContainer, data.qrSvg || "");
          if (totpSecretInput) totpSecretInput.value = data.secretBase32 || "";
          if (totpOtpauthLink) {
            const uri = typeof data.otpauthUri === "string" ? data.otpauthUri : "";
            totpOtpauthLink.textContent = uri || "Open in authenticator app";
            totpOtpauthLink.setAttribute("href", uri.toLowerCase().startsWith("otpauth://") ? uri : "#");
          }
          if (totpSetupPanel) totpSetupPanel.classList.remove("hidden");
          const codeInput = document.getElementById("totp-confirm-code");
          if (codeInput) codeInput.focus();
        } catch (err) {
          showError(err && err.message ? err.message : "Could not start authenticator setup.", err);
        } finally {
          setBusy(totpBeginBtn, false);
        }
      });
    }

    if (copyTotpSecretBtn) {
      copyTotpSecretBtn.addEventListener("click", () => {
        copyText(totpSecretInput ? totpSecretInput.value : "", copyTotpSecretBtn);
      });
    }

    if (copyTotpUriBtn) {
      copyTotpUriBtn.addEventListener("click", () => {
        const href = totpOtpauthLink ? (totpOtpauthLink.getAttribute("href") || "") : "";
        if (href && href !== "#") copyText(href, copyTotpUriBtn);
      });
    }

    if (totpConfirmForm) {
      totpConfirmForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearAlerts();
        const codeInput = document.getElementById("totp-confirm-code");
        const code = codeInput ? codeInput.value.trim() : "";
        if (!code) {
          showError("Enter the 6-digit code shown in your authenticator app.");
          if (codeInput) codeInput.focus();
          return;
        }
        setBusy(totpConfirmBtn, true, "Activating...");
        try {
          const result = await apiPost("/api/account/totp/confirm", { code });
          root.setAttribute("data-has-totp", "true");
          const badge = document.getElementById("badge-totp-status");
          if (badge) {
            badge.className = "badge badge-success";
            badge.textContent = "Enabled";
          }
          if (totpSetupPanel) totpSetupPanel.classList.add("hidden");
          if (totpBeginBtn) totpBeginBtn.textContent = "Rotate Authenticator App";
          if (codeInput) codeInput.value = "";
          if (Array.isArray(result.recoveryCodes) && result.recoveryCodes.length) {
            showRecoveryCodes(result.recoveryCodes);
          }
          showSuccess("Authenticator app enabled. Save your one-time recovery codes above.");
        } catch (err) {
          showError(err && err.message ? err.message : "Invalid verification code.", err);
        } finally {
          setBusy(totpConfirmBtn, false);
        }
      });
    }

    const sshForm = document.getElementById("form-ssh-sign");
    const sshSignBtn = document.getElementById("btn-ssh-sign");
    const sshOutputPanel = document.getElementById("ssh-cert-output-panel");
    const sshCertValue = document.getElementById("ssh-cert-value");
    const sshSerialEl = document.getElementById("ssh-cert-serial");
    const sshPrincipalsEl = document.getElementById("ssh-cert-principals");
    const sshExpiryEl = document.getElementById("ssh-cert-expiry");
    const copySshCertBtn = document.getElementById("btn-copy-ssh-cert");
    const downloadSshCertBtn = document.getElementById("btn-download-ssh-cert");

    function formatExpiryLabel(raw) {
      if (raw === undefined || raw === null || raw === "") return "-";
      if (typeof raw === "number" && Number.isFinite(raw)) {
        const ms = raw > 1e12 ? raw : raw * 1000;
        return new Date(ms).toISOString();
      }
      return String(raw);
    }

    if (sshForm) {
      sshForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearAlerts();
        const pkInput = document.getElementById("ssh-pubkey-input");
        const prInput = document.getElementById("ssh-principals-input");
        const ttlSelect = document.getElementById("ssh-ttl-select");
        const publicKey = pkInput ? pkInput.value.trim() : "";
        const rawPrincipals = prInput ? prInput.value.trim() : "";
        const ttlSeconds = ttlSelect ? Number(ttlSelect.value) : 3600;

        if (!publicKey) {
          showError("Paste an OpenSSH public key (e.g. ssh-ed25519 AAAA...).");
          if (pkInput) pkInput.focus();
          return;
        }
        const payload = {
          publicKey,
          ttlSeconds: Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? ttlSeconds : 3600,
        };
        if (rawPrincipals) {
          const parsedPrincipals = rawPrincipals
            .split(/[,\\s]+/)
            .map((p) => p.trim())
            .filter(Boolean);
          if (parsedPrincipals.length) {
            payload.principals = parsedPrincipals;
          }
        }

        setBusy(sshSignBtn, true, "Signing certificate...");
        try {
          const data = await apiPost("/api/account/ssh/sign", payload);
          const certText = typeof data.certificate === "string"
            ? data.certificate
            : (typeof data.cert === "string" ? data.cert : "");
          if (!certText) {
            throw new Error("Server returned no certificate content.");
          }
          if (sshCertValue) sshCertValue.value = certText.trim() + "\\n";
          if (sshSerialEl) sshSerialEl.textContent = "Serial: " + String(data.serial ?? "-");
          if (sshPrincipalsEl) {
            const plist = Array.isArray(data.principals) ? data.principals.join(", ") : "-";
            sshPrincipalsEl.textContent = "Principals: " + (plist || "-");
          }
          if (sshExpiryEl) {
            sshExpiryEl.textContent = "Expires: " + formatExpiryLabel(data.validBefore ?? data.expiresAt ?? data.valid_before);
          }
          if (sshOutputPanel) {
            sshOutputPanel.classList.remove("hidden");
            sshOutputPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
          showSuccess("Ephemeral SSH certificate issued.");
        } catch (err) {
          showError(err && err.message ? err.message : "Could not sign SSH certificate.");
        } finally {
          setBusy(sshSignBtn, false);
        }
      });
    }

    if (copySshCertBtn) {
      copySshCertBtn.addEventListener("click", () => {
        const text = sshCertValue ? sshCertValue.value : "";
        if (text) copyText(text, copySshCertBtn);
      });
    }

    if (downloadSshCertBtn) {
      downloadSshCertBtn.addEventListener("click", () => {
        const text = sshCertValue ? sshCertValue.value : "";
        if (!text) return;
        const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "id_ed25519-cert.pub";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }

    const credsList = document.getElementById("credentials-list");
    if (credsList) {
      credsList.addEventListener("click", async (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLButtonElement)) return;
        const action = target.getAttribute("data-action");
        const credentialId = target.getAttribute("data-credential-id");
        if (!action || !credentialId) return;

        const row = target.closest(".cred-item");
        if (!row) return;
        const revokeBtn = row.querySelector('[data-action="revoke-cred"]');
        const confirmBtn = row.querySelector('[data-action="confirm-revoke-cred"]');
        const cancelBtn = row.querySelector('[data-action="cancel-revoke-cred"]');

        if (action === "revoke-cred") {
          if (revokeBtn) revokeBtn.classList.add("hidden");
          if (confirmBtn) confirmBtn.classList.remove("hidden");
          if (cancelBtn) cancelBtn.classList.remove("hidden");
          return;
        }
        if (action === "cancel-revoke-cred") {
          if (revokeBtn) revokeBtn.classList.remove("hidden");
          if (confirmBtn) confirmBtn.classList.add("hidden");
          if (cancelBtn) cancelBtn.classList.add("hidden");
          return;
        }
        if (action === "confirm-revoke-cred") {
          clearAlerts();
          setBusy(target, true, "Revoking...");
          try {
            await apiPost("/api/account/credentials/delete", { credentialId });
            row.remove();
            if (!credsList.querySelector(".cred-item")) {
              const empty = document.getElementById("creds-empty");
              if (empty) empty.classList.remove("hidden");
            }
            showSuccess("Credential revoked.");
          } catch (err) {
            setBusy(target, false);
            if (revokeBtn) revokeBtn.classList.remove("hidden");
            if (confirmBtn) confirmBtn.classList.add("hidden");
            if (cancelBtn) cancelBtn.classList.add("hidden");
            showError(err && err.message ? err.message : "Could not revoke credential.", err);
          }
        }
      });
    }

    const otcCreateForm = document.getElementById("form-otc-create");
    const otcCreateBtn = document.getElementById("btn-otc-create");
    const otcOutputPanel = document.getElementById("otc-output-panel");
    const otcQrContainer = document.getElementById("otc-qr-container");
    const otcCodeInput = document.getElementById("otc-generated-code");
    const otcLinkInput = document.getElementById("otc-generated-link");
    const otcCopyCodeBtn = document.getElementById("btn-copy-otc-code");
    const otcCopyLinkBtn = document.getElementById("btn-copy-otc-link");
    const otcListEl = document.getElementById("otc-list");
    const otcEmptyEl = document.getElementById("otc-empty");

    function formatShortDur(sec) {
      if (sec % 3600 === 0) return (sec / 3600) + "h";
      if (sec % 60 === 0) return (sec / 60) + "m";
      return sec + "s";
    }

    function appendOtcRow(otc) {
      if (!otcListEl || !otc || !otc.id) return;
      if (otcEmptyEl) otcEmptyEl.classList.add("hidden");

      const li = document.createElement("li");
      li.className = "cred-item otc-item";
      li.setAttribute("data-otc-id", otc.id);

      const meta = document.createElement("div");
      meta.className = "cred-meta";

      const titleRow = document.createElement("div");
      titleRow.className = "cred-title-row";
      const nameSpan = document.createElement("span");
      nameSpan.className = "cred-name";
      nameSpan.textContent = otc.label || "Untitled untrusted device";
      const prefixBadge = document.createElement("span");
      prefixBadge.className = "badge badge-neutral input-mono";
      prefixBadge.textContent = (otc.codePrefix || "XXXX") + "-••••-••••";
      const statusBadge = document.createElement("span");
      statusBadge.className = "badge badge-accent";
      statusBadge.textContent = "Unused";
      titleRow.appendChild(nameSpan);
      titleRow.appendChild(prefixBadge);
      titleRow.appendChild(statusBadge);

      const dates = document.createElement("div");
      dates.className = "cred-dates";
      const codeTtlSpan = document.createElement("span");
      codeTtlSpan.textContent = "Code TTL: " + formatShortDur(Number(otc.codeTtlSeconds) || 300);
      const sep1 = document.createElement("span");
      sep1.className = "dot-sep";
      sep1.setAttribute("aria-hidden", "true");
      sep1.textContent = "·";
      const sessTtlSpan = document.createElement("span");
      sessTtlSpan.textContent = "Session TTL: " + formatShortDur(Number(otc.sessionTtlSeconds) || 3600);
      const sep2 = document.createElement("span");
      sep2.className = "dot-sep";
      sep2.setAttribute("aria-hidden", "true");
      sep2.textContent = "·";
      const expSpan = document.createElement("span");
      expSpan.textContent = "Code expires: " + formatExpiryLabel(otc.expiresAt);
      dates.appendChild(codeTtlSpan);
      dates.appendChild(sep1);
      dates.appendChild(sessTtlSpan);
      dates.appendChild(sep2);
      dates.appendChild(expSpan);

      meta.appendChild(titleRow);
      meta.appendChild(dates);

      const actions = document.createElement("div");
      actions.className = "cred-actions";
      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-danger-ghost btn-sm";
      revokeBtn.setAttribute("data-action", "revoke-otc");
      revokeBtn.setAttribute("data-otc-id", otc.id);
      revokeBtn.textContent = "Revoke";
      actions.appendChild(revokeBtn);

      li.appendChild(meta);
      li.appendChild(actions);
      otcListEl.insertBefore(li, otcListEl.firstChild);
    }

    if (otcCreateForm) {
      otcCreateForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearAlerts();
        const labelInput = document.getElementById("otc-label-input");
        const codeTtlSelect = document.getElementById("otc-code-ttl-select");
        const sessionTtlSelect = document.getElementById("otc-session-ttl-select");
        const label = labelInput ? labelInput.value.trim() : "";
        const codeTtlSeconds = codeTtlSelect ? Number(codeTtlSelect.value) : 300;
        const sessionTtlSeconds = sessionTtlSelect ? Number(sessionTtlSelect.value) : 3600;

        setBusy(otcCreateBtn, true, "Generating...");
        try {
          const data = await apiPost("/api/account/otc/create", {
            label,
            codeTtlSeconds,
            sessionTtlSeconds,
          });
          const otc = data && data.otc ? data.otc : null;
          if (!otc || !otc.code) {
            throw new Error("Server returned no one-time code.");
          }
          if (otcQrContainer) renderSanitizedSvg(otcQrContainer, otc.qrSvg || "");
          if (otcCodeInput) otcCodeInput.value = otc.code;
          if (otcLinkInput) otcLinkInput.value = otc.quickLoginUrl || "";
          if (otcOutputPanel) {
            otcOutputPanel.classList.remove("hidden");
            otcOutputPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
          if (labelInput) labelInput.value = "";
          appendOtcRow(otc);
          showSuccess("One-time login code generated. Copy or scan it before it expires.");
        } catch (err) {
          showError(err && err.message ? err.message : "Could not generate one-time code.", err);
        } finally {
          setBusy(otcCreateBtn, false);
        }
      });
    }

    if (otcCopyCodeBtn) {
      otcCopyCodeBtn.addEventListener("click", () => {
        copyText(otcCodeInput ? otcCodeInput.value : "", otcCopyCodeBtn);
      });
    }
    if (otcCopyLinkBtn) {
      otcCopyLinkBtn.addEventListener("click", () => {
        copyText(otcLinkInput ? otcLinkInput.value : "", otcCopyLinkBtn);
      });
    }

    if (otcListEl) {
      otcListEl.addEventListener("click", async (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLButtonElement)) return;
        if (target.getAttribute("data-action") !== "revoke-otc") return;
        const otcId = target.getAttribute("data-otc-id");
        if (!otcId) return;
        clearAlerts();
        setBusy(target, true, "Revoking...");
        try {
          const data = await apiPost("/api/account/otc/revoke", { otcId });
          const row = target.closest(".otc-item");
          if (row) {
            const statusBadge = row.querySelector(".badge-accent, .badge-warning");
            if (statusBadge) {
              statusBadge.className = "badge badge-danger";
              statusBadge.textContent = "Revoked";
            }
          }
          target.remove();
          showSuccess(
            data && data.deletedSession
              ? "One-time code revoked and its active untrusted session was signed out."
              : "One-time code revoked.",
          );
        } catch (err) {
          setBusy(target, false);
          showError(err && err.message ? err.message : "Could not revoke one-time code.");
        }
      });
    }

    const copyInstallCmdBtn = document.getElementById("btn-copy-agent-install");
    const installCmdInput = document.getElementById("ssh-agent-install-cmd");
    if (copyInstallCmdBtn && installCmdInput) {
      copyInstallCmdBtn.addEventListener("click", () => {
        copyText(installCmdInput.value || "", copyInstallCmdBtn);
      });
    }

    const sshAgentsListEl = document.getElementById("ssh-agents-list");
    const sshAgentsEmptyEl = document.getElementById("ssh-agents-empty");
    if (sshAgentsListEl) {
      sshAgentsListEl.addEventListener("click", async (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLButtonElement)) return;
        const action = target.getAttribute("data-action");
        const agentId = target.getAttribute("data-agent-id");
        if (!agentId) return;
        const row = target.closest(".ssh-agent-item");
        if (!row) return;

        if (action === "save-ssh-agent") {
          clearAlerts();
          const nameInput = row.querySelector(".ssh-agent-name-input");
          const usersInput = row.querySelector(".ssh-agent-users-input");
          const groupSelect = row.querySelector(".ssh-agent-group-select");
          const groupRootCheckbox = row.querySelector(".ssh-agent-group-root-checkbox");
          const name = nameInput ? nameInput.value.trim() : "";
          const allowedUsers = usersInput ? usersInput.value.trim() : "";
          const allowedGroupId = groupSelect ? groupSelect.value : "";
          const allowGroupRoot = Boolean(allowedGroupId && groupRootCheckbox && groupRootCheckbox.checked);

          setBusy(target, true, "Saving...");
          try {
            const data = await apiPost("/api/account/ssh/agents/update", {
              agentId,
              name,
              allowedUsers,
              allowedGroupId,
              allowGroupRoot,
            });
            const updated = data && data.agent ? data.agent : null;
            if (updated) {
              const titleEl = row.querySelector(".ssh-agent-title");
              if (titleEl) titleEl.textContent = updated.name;
              if (nameInput) nameInput.value = updated.name;
              if (usersInput && Array.isArray(updated.allowedUsers)) {
                usersInput.value = updated.allowedUsers.join(",");
              }
              if (groupRootCheckbox) {
                groupRootCheckbox.checked = Boolean(updated.allowedGroupId && updated.allowGroupRoot);
              }
              const badgeEl = row.querySelector(".badge-group, .badge-neutral:last-child, .badge-warning");
              const allBadges = row.querySelectorAll(".cred-title-row .badge");
              const statusBadge = allBadges.length >= 3 ? allBadges[allBadges.length - 1] : badgeEl;
              if (statusBadge) {
                if (updated.allowedGroupId) {
                  statusBadge.className = updated.ownerStillInGroup ? "badge badge-group" : "badge badge-warning";
                  statusBadge.textContent = updated.ownerStillInGroup
                    ? "Shared: " + (updated.allowedGroupName || "Group")
                    : "Group access paused";
                } else {
                  statusBadge.className = "badge badge-neutral";
                  statusBadge.textContent = "Owner only";
                }
              }
            }
            showSuccess("SSH agent settings saved.");
          } catch (err) {
            showError(err && err.message ? err.message : "Could not update SSH agent.", err);
          } finally {
            setBusy(target, false);
          }
          return;
        }

        if (action === "revoke-ssh-agent") {
          clearAlerts();
          setBusy(target, true, "Unlinking...");
          try {
            await apiPost("/api/account/ssh/agents/revoke", { agentId });
            row.remove();
            if (!sshAgentsListEl.querySelector(".ssh-agent-item") && sshAgentsEmptyEl) {
              sshAgentsEmptyEl.classList.remove("hidden");
            }
            showSuccess("SSH agent unlinked and its token was revoked immediately.");
          } catch (err) {
            setBusy(target, false);
            showError(err && err.message ? err.message : "Could not unlink SSH agent.");
          }
        }
      });
    }

    const sessionsListEl = document.getElementById("sessions-list");
    const revokeOthersBtn = document.getElementById("btn-revoke-other-sessions");

    if (sessionsListEl) {
      sessionsListEl.addEventListener("click", async (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLButtonElement)) return;
        if (target.getAttribute("data-action") !== "revoke-session") return;
        const sessionId = target.getAttribute("data-session-id");
        if (!sessionId) return;
        clearAlerts();
        setBusy(target, true, "Signing out...");
        try {
          await apiPost("/api/account/sessions/revoke", { sessionId });
          const row = target.closest(".session-item");
          if (row) row.remove();
          if (revokeOthersBtn && !sessionsListEl.querySelector('[data-action="revoke-session"]')) {
            revokeOthersBtn.disabled = true;
          }
          showSuccess("Remote device session signed out.");
        } catch (err) {
          setBusy(target, false);
          showError(err && err.message ? err.message : "Could not sign out remote session.");
        }
      });
    }

    if (revokeOthersBtn) {
      revokeOthersBtn.addEventListener("click", async () => {
        clearAlerts();
        setBusy(revokeOthersBtn, true, "Signing out...");
        try {
          const data = await apiPost("/api/account/sessions/revoke-others", {});
          if (sessionsListEl) {
            sessionsListEl.querySelectorAll('[data-action="revoke-session"]').forEach((btn) => {
              const row = btn.closest(".session-item");
              if (row) row.remove();
            });
          }
          revokeOthersBtn.disabled = true;
          const count = data && typeof data.revokedCount === "number" ? data.revokedCount : 0;
          showSuccess("Signed out " + count + " other active session(s).");
        } catch (err) {
          setBusy(revokeOthersBtn, false);
          showError(err && err.message ? err.message : "Could not sign out other devices.");
        }
      });
    }
  }

  function initDevicePage() {
    const form = document.getElementById("form-device-auth");
    const codeInput = document.getElementById("device-user-code");
    const approveBtn = document.getElementById("btn-device-approve");
    const denyBtn = document.getElementById("btn-device-deny");
    const formSection = document.getElementById("device-form-section");
    const decisionPanel = document.getElementById("device-decision-panel");
    const decisionTitle = document.getElementById("device-decision-title");
    const decisionBody = document.getElementById("device-decision-body");

    async function submitDecision(action) {
      clearAlerts();
      const userCode = codeInput ? codeInput.value.trim().toUpperCase() : "";
      if (!userCode) {
        showError("Enter the verification code shown in your terminal.");
        if (codeInput) codeInput.focus();
        return;
      }
      const isApprove = action === "approve";
      const activeBtn = isApprove ? approveBtn : denyBtn;
      const otherBtn = isApprove ? denyBtn : approveBtn;
      setBusy(activeBtn, true, isApprove ? "Approving..." : "Denying...");
      if (otherBtn) otherBtn.disabled = true;
      try {
        await apiPost(isApprove ? "/api/device/approve" : "/api/device/deny", { userCode });
        if (formSection) formSection.classList.add("hidden");
        if (decisionPanel) {
          decisionPanel.className = "device-decision-box " + (isApprove ? "alert-success" : "alert-error");
        }
        if (decisionTitle) {
          decisionTitle.textContent = isApprove ? "Device authorized" : "Authorization denied";
        }
        if (decisionBody) {
          decisionBody.textContent = isApprove
            ? "You can return to your terminal now. Your CLI will finish issuing your short-lived SSH certificate."
            : "The request was denied and no token or certificate was issued. You may close this window.";
        }
      } catch (err) {
        setBusy(activeBtn, false);
        if (otherBtn) otherBtn.disabled = false;
        showError(err && err.message ? err.message : "Could not complete device authorization.");
      }
    }

    if (form) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        submitDecision("approve");
      });
    }
    if (denyBtn) {
      denyBtn.addEventListener("click", () => {
        submitDecision("deny");
      });
    }
  }

  function initSshApprovePage() {
    const form = document.getElementById("form-ssh-approve");
    const codeInput = document.getElementById("ssh-approve-code");
    const approveBtn = document.getElementById("btn-ssh-approve");
    const denyBtn = document.getElementById("btn-ssh-deny");
    const formSection = document.getElementById("ssh-approve-form-section");
    const decisionPanel = document.getElementById("ssh-decision-panel");
    const decisionTitle = document.getElementById("ssh-decision-title");
    const decisionBody = document.getElementById("ssh-decision-body");

    async function submitDecision(action) {
      clearAlerts();
      const code = codeInput ? codeInput.value.trim().toUpperCase() : "";
      if (!code) {
        showError("Enter the verification code shown in your terminal.");
        if (codeInput) codeInput.focus();
        return;
      }
      const isApprove = action === "approve";
      const activeBtn = isApprove ? approveBtn : denyBtn;
      const otherBtn = isApprove ? denyBtn : approveBtn;
      setBusy(activeBtn, true, isApprove ? "Approving..." : "Denying...");
      if (otherBtn) otherBtn.disabled = true;
      try {
        await apiPost(isApprove ? "/api/ssh/web/approve" : "/api/ssh/web/deny", { code });
        if (formSection) formSection.classList.add("hidden");
        if (decisionPanel) {
          decisionPanel.className = "device-decision-box " + (isApprove ? "alert-success" : "alert-error");
        }
        if (decisionTitle) {
          decisionTitle.textContent = isApprove ? "SSH login approved" : "SSH login denied";
        }
        if (decisionBody) {
          decisionBody.textContent = isApprove
            ? "SSH login approved — return to your terminal."
            : "SSH login denied. No certificate was issued. You may close this window.";
        }
      } catch (err) {
        setBusy(activeBtn, false);
        if (otherBtn) otherBtn.disabled = false;
        showError(err && err.message ? err.message : "Could not complete SSH approval.");
      }
    }

    if (form) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        submitDecision("approve");
      });
    }
    if (denyBtn) {
      denyBtn.addEventListener("click", () => {
        submitDecision("deny");
      });
    }
  }

  function initSshLinkPage() {
    const form = document.getElementById("form-ssh-link");
    const codeInput = document.getElementById("ssh-link-code");
    const nameInput = document.getElementById("ssh-link-name");
    const usersInput = document.getElementById("ssh-link-users");
    const groupSelect = document.getElementById("ssh-link-group");
    const allowGroupRootCheckbox = document.getElementById("ssh-link-allow-group-root");
    const approveBtn = document.getElementById("btn-ssh-link-approve");
    const denyBtn = document.getElementById("btn-ssh-link-deny");
    const formSection = document.getElementById("ssh-link-form-section");
    const decisionPanel = document.getElementById("ssh-link-decision-panel");
    const decisionTitle = document.getElementById("ssh-link-decision-title");
    const decisionBody = document.getElementById("ssh-link-decision-body");

    async function submitDecision(action) {
      clearAlerts();
      const code = codeInput ? codeInput.value.trim().toUpperCase() : "";
      if (!code) {
        showError("Enter the verification code shown by the SSH agent installer.");
        if (codeInput) codeInput.focus();
        return;
      }
      const isApprove = action === "approve";
      const activeBtn = isApprove ? approveBtn : denyBtn;
      const otherBtn = isApprove ? denyBtn : approveBtn;
      setBusy(activeBtn, true, isApprove ? "Linking..." : "Denying...");
      if (otherBtn) otherBtn.disabled = true;
      try {
        const selectedGroupId = groupSelect ? groupSelect.value : "";
        const payload = isApprove
          ? {
              code,
              name: nameInput ? nameInput.value.trim() : "",
              allowedUsers: usersInput ? usersInput.value.trim() : "",
              allowedGroupId: selectedGroupId,
              allowGroupRoot: Boolean(selectedGroupId && allowGroupRootCheckbox && allowGroupRootCheckbox.checked),
            }
          : { code };
        const data = await apiPost(
          isApprove ? "/api/ssh/web/link/approve" : "/api/ssh/web/link/deny",
          payload,
        );
        if (formSection) formSection.classList.add("hidden");
        if (decisionPanel) {
          decisionPanel.className = "device-decision-box " + (isApprove ? "alert-success" : "alert-error");
        }
        if (decisionTitle) {
          decisionTitle.textContent = isApprove ? "SSH agent linked" : "Agent linking denied";
        }
        if (decisionBody) {
          if (isApprove) {
            const agent = data && data.agent ? data.agent : null;
            const scopeMsg =
              agent && agent.allowedGroupName
                ? " Shared with group " + agent.allowedGroupName + "."
                : " Accessible only to you.";
            decisionBody.textContent =
              "SSH agent linked" +
              (agent && agent.id ? " (" + agent.id + ")" : "") +
              " — return to your terminal to finish setup." +
              scopeMsg;
          } else {
            decisionBody.textContent =
              "Agent linking denied. No agent credential was created. You may close this window.";
          }
        }
      } catch (err) {
        setBusy(activeBtn, false);
        if (otherBtn) otherBtn.disabled = false;
        showError(err && err.message ? err.message : "Could not complete SSH agent linking.");
      }
    }

    if (form) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        submitDecision("approve");
      });
    }
    if (denyBtn) {
      denyBtn.addEventListener("click", () => {
        submitDecision("deny");
      });
    }
  }

  function initResetPasswordPage() {
    const form = document.getElementById("form-reset-password");
    const newInput = document.getElementById("reset-new-password");
    const confirmInput = document.getElementById("reset-confirm-password");
    const submitBtn = document.getElementById("btn-reset-password");
    const formSection = document.getElementById("reset-form-section");
    const successPanel = document.getElementById("reset-success-panel");
    if (!form) return;

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearAlerts();
      const newPassword = newInput ? newInput.value : "";
      const confirmPassword = confirmInput ? confirmInput.value : "";
      if (newPassword.length < 12 || newPassword.length > 1024) {
        showError("Password must be between 12 and 1024 characters.");
        if (newInput) newInput.focus();
        return;
      }
      if (newPassword !== confirmPassword) {
        showError("New passwords do not match.");
        if (confirmInput) confirmInput.focus();
        return;
      }
      setBusy(submitBtn, true, "Resetting password...");
      try {
        await apiPost("/api/auth/password-reset", { newPassword });
        if (newInput) newInput.value = "";
        if (confirmInput) confirmInput.value = "";
        if (formSection) formSection.classList.add("hidden");
        if (successPanel) successPanel.classList.remove("hidden");
        showSuccess("Password updated. All previous sessions have been signed out.");
      } catch (err) {
        setBusy(submitBtn, false);
        showError(err && err.message ? err.message : "Could not reset password.");
      }
    });
  }

  bindLogoutButton();
  if (page === "login") {
    initLoginPage();
  } else if (page === "enroll") {
    initEnrollPage();
  } else if (page === "device") {
    initDevicePage();
  } else if (page === "ssh-approve") {
    initSshApprovePage();
  } else if (page === "ssh-link") {
    initSshLinkPage();
  } else if (page === "reset-password") {
    initResetPasswordPage();
  }
})();
`;
