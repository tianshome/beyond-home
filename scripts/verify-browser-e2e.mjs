/**
 * Secret-free Playwright + CDP WebAuthn E2E verifier for j7n BeyondCorp SSO.
 *
 * Usage inside cached Playwright container:
 *   sudo -n docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
 *     -v /dev/shm/j7n-e2e:/work \
 *     -v /home/ubuntu/cf-zero-trust/scripts/verify-browser-e2e.mjs:/verify.mjs:ro \
 *     --entrypoint node mcr.microsoft.com/playwright/mcp:latest /verify.mjs /work/invite.txt
 */
import fs from "node:fs";
import { chromium } from "/app/node_modules/playwright/index.mjs";

const PLAYWRIGHT_CHROME =
  process.env.CHROME_PATH || "/ms-playwright/chromium-1212/chrome-linux/chrome";
const TARGET_URL = process.env.E2E_TARGET_URL || "https://apache2-yngp2-201.j7n.me/";
const EXPECTED_TITLE = process.env.E2E_EXPECTED_TITLE || "Apache2 Ubuntu Default Page: It works";
const SIBLING_SUBDOMAIN = process.env.E2E_SIBLING_URL || "https://book.j7n.me/";
const inviteFile = process.argv[2] || process.env.INVITE_FILE;

if (!inviteFile || !fs.existsSync(inviteFile)) {
  console.error("Usage: node verify-browser-e2e.mjs <path-to-single-use-invite-file>");
  process.exit(1);
}
function resolveDefaultIdpBaseUrl(): string {
  if (process.env.SSO_BASE_URL?.trim()) {
    return process.env.SSO_BASE_URL.trim().replace(/\/+$/, "");
  }
  const localConfigPath = new URL("../infra/local.config.json", import.meta.url);
  if (fs.existsSync(localConfigPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(localConfigPath, "utf8"));
      if (typeof parsed.idpBaseUrl === "string" && parsed.idpBaseUrl.trim().length > 0) {
        return parsed.idpBaseUrl.trim().replace(/\/+$/, "");
      }
    } catch {
      // Fall through to default placeholder URL.
    }
  }
  return "https://auth.example.org";
}

const IDP_BASE_URL = resolveDefaultIdpBaseUrl();
const IDP_ORIGIN = new URL(IDP_BASE_URL).origin;
const inviteUrl = fs.readFileSync(inviteFile, "utf8").trim();
if (!inviteUrl.startsWith(`${IDP_BASE_URL}/enroll?token=`)) {
  console.error("Invalid invite URL format in invite file");
  process.exit(1);
}

function redactUrl(raw, base) {
  try {
    const u = new URL(raw, base);
    const keys = Array.from(u.searchParams.keys());
    const meta = [];
    for (const k of ["client_id", "code_challenge_method", "scope", "response_type"]) {
      if (u.searchParams.has(k)) meta.push(`${k}=${u.searchParams.get(k)}`);
    }
    return `${u.protocol}//${u.host}${u.pathname}${keys.length ? ` (keys=${keys.join(",")}${meta.length ? "; " + meta.join("; ") : ""})` : ""}`;
  } catch {
    return `<invalid-url len=${String(raw).length}>`;
  }
}

function summarizeSetCookies(headersArray) {
  const out = [];
  for (const h of headersArray || []) {
    if (h.name.toLowerCase() !== "set-cookie") continue;
    const parts = h.value.split(";").map((p) => p.trim());
    const name = parts[0].split("=")[0];
    const attrs = parts.slice(1).filter((p) => /^(domain|path|samesite|secure|httponly|max-age)/i.test(p));
    out.push(`${name}(${attrs.join(",")})`);
  }
  return out;
}

const browser = await chromium.launch({
  executablePath: PLAYWRIGHT_CHROME,
  headless: true,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
});

const context = await browser.newContext({ ignoreHTTPSErrors: false });
const page = await context.newPage();
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: {
    protocol: "ctap2",
    transport: "internal",
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
  },
});

let phase = "enroll";
const hops = [];
let sawDoubleBaseDomain = false;

page.on("response", async (res) => {
  const req = res.request();
  if (!["document", "fetch", "xhr"].includes(req.resourceType())) return;
  const headers = await res.allHeaders().catch(() => ({}));
  const rawArr = await res.headersArray().catch(() => []);
  const locRaw = headers["location"] || "";
  if (res.url().includes(".j7n.me.j7n.me") || locRaw.includes(".j7n.me.j7n.me")) {
    sawDoubleBaseDomain = true;
  }
  const loc = locRaw ? redactUrl(locRaw, res.url()) : "";
  const sc = summarizeSetCookies(rawArr);
  const line = `[${phase}] [${res.status()}] ${req.method()} ${redactUrl(res.url())}${loc ? ` -> Location ${loc}` : ""}${sc.length ? ` | Set-Cookie: ${sc.join(" ")}` : ""}`;
  hops.push({ phase, status: res.status(), url: res.url(), loc: locRaw, line });
  console.log(line);
});

page.on("requestfailed", (req) => {
  if (!["document", "fetch", "xhr"].includes(req.resourceType())) return;
  if (req.url().includes(".j7n.me.j7n.me")) sawDoubleBaseDomain = true;
  console.log(`[${phase}] [FAIL] ${req.method()} ${redactUrl(req.url())} :: ${req.failure()?.errorText || "unknown"}`);
});

try {
  // 1. Enroll virtual passkey via single-use invite
  await page.goto(inviteUrl, { waitUntil: "networkidle", timeout: 20000 });
  await page.fill("#passkey-name", "E2E Virtual Passkey");
  const [regRes] = await Promise.all([
    page.waitForResponse((r) => r.url().includes("/api/account/webauthn/register/verify"), { timeout: 15000 }),
    page.click("#btn-register-passkey"),
  ]);
  if (regRes.status() !== 200) throw new Error(`Passkey registration failed: HTTP ${regRes.status()}`);
  await page.waitForSelector(".cred-item", { timeout: 10000 });
  console.log("PASS 1/5: Virtual passkey enrolled");

  // 2. Logout cleanly
  await Promise.all([
    page.waitForURL((u) => u.origin === IDP_ORIGIN && u.pathname === "/", { timeout: 10000 }),
    page.click("#btn-logout"),
  ]);
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(300);
  console.log("PASS 2/5: Logged out cleanly");

  // 3. Cold SSO login to apache2-yngp2-201.j7n.me
  phase = "cold-sso";
  await page.goto(TARGET_URL, { waitUntil: "commit", timeout: 20000 });
  await page.waitForSelector("#btn-passkey-signin", { timeout: 25000 });

  // Note: conditional mediation with automaticPresenceSimulation may already be completing;
  // click only if still on the login screen.
  const navPromise = page.waitForURL((u) => u.href.startsWith(TARGET_URL), { timeout: 25000 });
  await page.click("#btn-passkey-signin").catch(() => {});
  await navPromise;
  await page.waitForLoadState("domcontentloaded");

  const finalTitle = await page.title();
  const finalUrl = page.url();
  if (sawDoubleBaseDomain) {
    throw new Error("REGRESSION: observed .j7n.me.j7n.me redirect during SSO flow!");
  }
  if (!finalUrl.startsWith(TARGET_URL) || finalTitle !== EXPECTED_TITLE) {
    throw new Error(`Unexpected landing page: url=${redactUrl(finalUrl)} title=${JSON.stringify(finalTitle)}`);
  }
  console.log(`PASS 3/5: Cold login landed on ${redactUrl(finalUrl)} with exact title "${finalTitle}"`);

  // 4. Reload returns 200 without re-auth
  phase = "reload";
  const reloadRes = await page.reload({ waitUntil: "domcontentloaded", timeout: 15000 });
  const reloadTitle = await page.title();
  if (!reloadRes || reloadRes.status() !== 200 || reloadTitle !== EXPECTED_TITLE) {
    throw new Error(`Reload failed: status=${reloadRes?.status()} title=${JSON.stringify(reloadTitle)}`);
  }
  console.log(`PASS 4/5: Reload returned HTTP ${reloadRes.status()} "${reloadTitle}"`);

  // 5. Second *.j7n.me subdomain must achieve seamless SSO (NO IdP login prompt!)
  phase = "sibling-sso";
  const sibRes = await page.goto(SIBLING_SUBDOMAIN, { waitUntil: "domcontentloaded", timeout: 20000 }).catch((err) => {
    throw new Error(`Sibling navigation error: ${err.message}`);
  });
  const sibUrl = page.url();
  if (sawDoubleBaseDomain) {
    throw new Error("REGRESSION: observed .j7n.me.j7n.me redirect on sibling subdomain!");
  }
  if (sibUrl.startsWith(`${IDP_ORIGIN}/`)) {
    throw new Error(`Sibling subdomain prompted login again: ${redactUrl(sibUrl)}`);
  }
  const sibHost = new URL(sibUrl).hostname;
  const expectedSibHost = new URL(SIBLING_SUBDOMAIN).hostname;
  if (sibHost !== expectedSibHost) {
    throw new Error(`Sibling landed on unexpected host: ${sibHost} (expected ${expectedSibHost})`);
  }
  const sibSawAccessAuth = hops.some(
    (h) => h.phase === "sibling-sso" && h.url.includes("tianshome.cloudflareaccess.com/cdn-cgi/access/login/"),
  );
  console.log(
    `PASS 5/5: Sibling ${expectedSibHost} seamless SSO (HTTP ${sibRes?.status()}, no IdP login prompt, cf_reused_session=${sibSawAccessAuth})`,
  );

  // Also summarize cookie names/domains (NO values!)
  const cookies = await context.cookies();
  console.log("[cookies]", cookies.map((c) => `${c.name}@${c.domain}${c.path}`));
} finally {
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId }).catch(() => {});
  await browser.close();
}
