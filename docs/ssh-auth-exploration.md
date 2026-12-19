# SSH Authentication Architecture Blueprint for `auth.example.org`

> **Status:** Exploration & Engineering Blueprint (no live Cloudflare, `src/**`, `infra/**`, or `~/.ssh/config` mutations performed)  
> **Verified Against:** Live official documentation retrieved December 19, 2026 (Cloudflare One `.md` docs, Cloudflare Workers Web Crypto & compat flags, `openpubkey/opkssh`, `openpubkey/openpubkey v0.30.1`, OpenSSH `PROTOCOL.certkeys v1.19`)

---

## 1. Executive Summary & Live Environment Context

Our self-hosted BeyondCorp Identity Provider at **`https://auth.example.org`** (Cloudflare Workers `j7n-sso-idp`, `compatibilityDate: "2026-12-19"`, D1 `j7n-sso-db`, SQLite-backed Durable Objects `AUTH_COORDINATOR`) provides:
- **OIDC 1.0 Discovery & JWKS**: `/.well-known/openid-configuration`, `/.well-known/jwks.json` (`ES256` ECDSA P-256 signing key), `PKCE S256`, `client_secret_basic` & `client_secret_post`.
- **Strong MFA**: Discoverable **Passkeys** (`uv` verified or step-up), **FIDO U2F** security keys (`allowCredentials` + `userVerification: "discouraged"`), and **TOTP** (AES-256-GCM at rest + single-use recovery codes).
- **Custom Claims**: `groups`, `amr`, `preferred_username`, `email`, `email_verified`, `name`, `sub` (1h `id_token` TTL).
- **Zero Trust Org**: `tianshome.cloudflareaccess.com`, gating `*.j7n.me`, `j7n.me`, and `vscode-mtrl6-local.j7n.me.j7n.me` under Access Application `j7n.me Internal Sites (BeyondCorp)` with two reusable policies (`j7n-sso-members-allow` and `j7n-cli-service-auth`).

Local client baseline observed on this host (read-only):
- **OpenSSH**: `OpenSSH_8.2p1 Ubuntu-4ubuntu0.13` (first release with hardware FIDO2 `ed25519-sk`/`ecdsa-sk` support; `scp` still defaults to legacy SCP protocol rather than SFTP, which changed in OpenSSH 9.0+).
- **`cloudflared`**: `2023.4.1` (3.5+ years old — supports `TUNNEL_SERVICE_TOKEN_ID` / `TUNNEL_SERVICE_TOKEN_SECRET` env vars and `--short-lived-cert`, but upgrading to a current 2026 release is recommended for protocol/TLS/QUIC fixes).

**Two target host archetypes:**
1. **Root-controlled Ubuntu servers & border routers** (`yngp2`, `mtrl2`, `mtrl6`, `akld1`) reachable over direct IPv6 / WireGuard / BGP where tunnel detour latency and Cloudflare data-plane coupling are undesirable.
2. **Non-root shared HPC compute nodes** (`mila-cluster-compute-node-ssh.j7n.me` → `tcp://localhost:22`, `~/.ssh/config` `Host mila-compute` using `ProxyCommand /usr/local/bin/cloudflared access ssh --hostname %h`) running inside an unprivileged Slurm job where root `sshd_config` is controlled by cluster admins (`FreeIPA` + `/usr/bin/sss_ssh_authorizedkeys` + `pam_slurm_adopt.so`).

**Bottom-line recommendation:**
- **Root servers & routers:** Deploy **Pattern 2B (Workers-native Ed25519 OpenSSH User CA inside `auth.example.org`)** for zero-tunnel direct IPv6/WireGuard SSH with 1h ephemeral certificates, keeping one offline FIDO2 `ed25519-sk` break-glass key. Layer **Pattern 1B (ZTIA)** selectively only on hosts where you specifically want Cloudflare HPKE-encrypted SSH command logging or zero inbound firewall rules.
- **Non-root `mila-compute` Slurm nodes:** Keep the **Cloudflare Access `*.j7n.me` outer gate** (with either interactive browser auth or a dedicated Service Token wrapper script) + **FreeIPA-managed hardware FIDO2 `ed25519-sk`** (or existing FreeIPA key if cluster policies restrict `-sk` keys) for inner SSH auth. Do **not** rely on Access short-lived SSH certs on Mila (you lack root to install `TrustedUserCAKeys`).

---

## 2. Pattern 1 — Cloudflare Access Short-Lived SSH Certificates & ZTIA

Cloudflare offers **two distinct, mutually incompatible** short-lived SSH certificate architectures as of December 2026.

### 2.1 Pattern 1A — Legacy Per-App Short-Lived Certificates (`cloudflared access ssh`)

> **Official status (docs modified `2026-12-07`):** Categorized as *Short-lived certificates (legacy)* — Cloudflare states it is *"not recommended for new deployments"* and incompatible with Gateway SSH command logging.

- **API endpoints:**
  - Create CA: `POST /accounts/{account_id}/access/apps/{app_id}/ca`
  - Retrieve CA public key: `GET /accounts/{account_id}/access/apps/{app_id}/ca`
  - CLI (`cf`): `cf zero-trust access applications short-lived-certificates create <APP_ID>` (or `get <APP_ID>`)
- **Server config:** Save the `ecdsa-sha2-nistp256 ... open-ssh-ca@cloudflareaccess.org` key to `/etc/ssh/ca.pub`, set `PubkeyAuthentication yes` and `TrustedUserCAKeys /etc/ssh/ca.pub` **above** conflicting `Include` directives, and reload `ssh` (`sudo systemctl reload ssh` on Debian/Ubuntu, never `restart`).
- **Client config:** Generate `~/.ssh/config` via:
  ```sh
  cloudflared access ssh-config --hostname vm.example.com --short-lived-cert
  # or via Cloudflare CLI:
  cf access ssh-config --hostname vm.example.com --short-lived-cert
  ```
  Produces:
  ```sshconfig
  Match host vm.example.com exec "/usr/local/bin/cloudflared access ssh-gen --hostname %h"
      HostName vm.example.com
      ProxyCommand /usr/local/bin/cloudflared access ssh --hostname %h
      IdentityFile ~/.cloudflared/vm.example.com-cf_key
      CertificateFile ~/.cloudflared/vm.example.com-cf_key-cert.pub
  ```
- **Pros:** No WARP / Cloudflare One Client required; works with just `cloudflared` on client and server.
- **Cons:** Legacy API; no SSH command logging; requires `ProxyCommand` (`mosh` does not work); per-app CA keys do not scale; principal is hardcoded to the email local-part.

### 2.2 Pattern 1B — Zero Trust Infrastructure Access (`ZTIA`, Recommended Cloudflare-Native Path)

Official docs (`ssh-infrastructure-access`, modified **`2026-12-18`**) replace both legacy per-app CAs and Gateway Audit SSH rules.

> [!IMPORTANT]
> **Gateway Audit SSH Deprecation & EOL:** Cloudflare's legacy Gateway `audit_ssh` network policy action was disabled for dashboard creation in December 2024, disabled for API/Terraform creation on **November 3, 2025**, disabled for edits on **January 15, 2026**, and reached **final End-of-Life on July 15, 2026** (earlier notices initially listed March 16, 2026 before the final July 15, 2026 sunset). All remaining legacy Audit SSH rules are non-functional; SSH command logging now requires **ZTIA (`gateway_ca`)**.

- **Architecture:**
  - Server runs `cloudflared` (or Cloudflare Mesh) with either a **Tunnel CIDR route** (IP targets) or a **hostname route** (**Hostname targets — Beta** as of Dec 2026, allowing DNS-based connections without static IP mappings).
  - Client runs **Cloudflare One Client (WARP)** in *Traffic and DNS* (or *Traffic only*) mode with Gateway TCP Proxy enabled and Split Tunnels configured to route the target CIDR/hostname through WARP.
  - **Distinct account-wide CA:** `POST /accounts/{account_id}/access/gateway_ca` (or `cf zero-trust access infrastructure ssh-ca create`) — permission `Access: SSH Auditing Write` or `Zero Trust Write`. Per-app CAs from `/access/apps/{id}/ca` **cannot** be used with the Gateway SSH proxy.
  - **Targets & Infrastructure App:**
    - `POST /accounts/{account_id}/infrastructure/targets` (supports `target_type: "ip"` with `virtual_network_id` or `target_type: "hostname"` + key-value `tags`). Note: `cf` CLI cannot create hostname targets yet — use Dashboard or API.
    - `POST /accounts/{account_id}/access/apps` with `"type": "infrastructure"`, `"target_criteria"` (port/protocol + tag `include`/`require`/`exclude`; one protocol per port).
    - **Policy gotcha:** Unlike `self_hosted` apps (like our `j7n.me` BeyondCorp app), **Infrastructure apps do NOT support reusable policies** — policies must be defined **inline** in the `policies` array with `connection_rules.ssh`:
      - `usernames`: explicit allowed POSIX accounts (e.g., `["ubuntu", "jacob-junqi.tian"]`).
      - `allow_email_alias`: `false` recommended to avoid accidental email-prefix logins.
      - `capabilities` (**Beta**): fine-grained booleans `shell`, `exec`, `sftp`, `local_port_forwarding`. Note: omitting `capabilities` reverts to backward-compatible defaults (`shell: true`, `exec: true`, `sftp: true`, `local_port_forwarding: false`). On OpenSSH 9.0+, `scp` uses SFTP (`sftp` controls it); on older OpenSSH (like local `8.2p1`) or `scp -O` / `rsync`, `exec` controls it.
  - **Post-quantum encryption:** Gateway SSH proxy defaults to `mlkem768x25519-sha256` key exchange on both ingress and egress legs.
  - **SSH command logging:** Available on **all plans** (including Free up to 50 users, 24h log retention). Downloadable logs are **HPKE-encrypted** using a customer-generated public key (`ssh-log-cli generate-key-pair`, uploaded via `PUT /accounts/{account_id}/gateway/audit_ssh_settings`) so Cloudflare cannot read them. Guaranteed SIEM export via Logpush (`ssh_logs` dataset, unencrypted payload) requires **Enterprise**.
  - **Independent MFA:** Optional PIV or FIDO2 hardware key check directly at the SSH proxy when connecting (distinct from IdP login).
  - **Documented limitations (as of Dec 2026):**
    - **Unsupported SSH features:** Remote port forwarding (`ssh -R`), `ProxyJump`, SSH agent forwarding, X11 forwarding.
    - **Session duration:** Configurable `session_duration` (default 24h), **AND** Cloudflare Gateway enforces a **10-hour maximum guaranteed duration** due to periodic service releases (active SSH sessions drop after ≤10h).
    - **No UDP / `mosh`:** Gateway TCP proxy + SSH proxy carry TCP SSH only.
    - **Port forwarding bypass warning:** `ssh -L` / `-D` / `-W` bypasses downstream Gateway/Access policies; only destination host:port is logged. Lock down target `sshd_config` with `PermitOpen` / `AllowTcpForwarding`.

### 2.3 Sequence Diagram (Pattern 1A vs Pattern 1B)

```mermaid
sequenceDiagram
    autonumber
    participant Client as SSH Client<br/>(cloudflared / WARP)
    participant Edge as Cloudflare Access /<br/>Gateway SSH Proxy
    participant IdP as auth.example.org<br/>(ES256 OIDC + Passkey/U2F)
    participant Tunnel as cloudflared Daemon<br/>(Server)
    participant SSHD as Target sshd<br/>(TrustedUserCAKeys /etc/ssh/ca.pub)

    alt Pattern 1A: Legacy Per-App SLC (cloudflared only)
        Client->>Edge: cloudflared access ssh-gen --hostname %h
        Edge->>IdP: OIDC /oauth2/authorize (PKCE S256)
        IdP-->>Client: Browser login (Passkey / U2F / TOTP)
        IdP-->>Edge: ES256 id_token (email, groups, amr)
        Edge-->>Client: Ephemeral cert signed by /apps/{id}/ca<br/>(principal = email local-part!)
        Client->>Edge: ProxyCommand (WebSocket/HTTPS)
        Edge->>Tunnel: Proxied TCP stream
        Tunnel->>SSHD: localhost:22 (presents cert)
        SSHD-->>Client: Authenticated if principal in auth_principals/%u
    else Pattern 1B: ZTIA (WARP + Gateway SSH Proxy)
        Client->>Edge: ssh ubuntu@target (intercepted by WARP -> TCP Proxy)
        Note over Edge,IdP: Device already enrolled via auth.example.org<br/>(optional independent FIDO2/PIV check)
        Edge->>Edge: Eval inline Access policy + connection_rules.ssh<br/>(usernames + capabilities + HPKE command log)
        Edge->>Edge: Mint ephemeral cert via gateway_ca<br/>(principal = requested POSIX user)
        Edge->>Tunnel: mlkem768x25519-sha256 proxied SSH
        Tunnel->>SSHD: localhost:22 (presents gateway_ca cert)
        SSHD-->>Client: Shell / exec / SFTP / local forward
    end
```

### 2.4 Principal Mismatch Analysis & Custom OIDC Claims

In **Pattern 1A** (legacy per-app CA), Cloudflare **always** sets the certificate's `valid principals` to the **lowercased email local-part** (e.g., `admin@j7n.moe` → principal `admin`). It **cannot** read a custom `posix_username` or `groups` claim from `auth.example.org` to populate legacy SSH cert principals! On real hosts:
- `yngp2` / `mtrl2` / `mtrl6` expect `ubuntu` (or `root` for break-glass).
- `mila-compute` expects an institutional POSIX user like `jacob-junqi.tian`.

**Solutions:**
1. **Recommended (Pattern 1A):** Use `AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u` (see [50-j7n-ca.conf](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/sshd_config.d/50-j7n-ca.conf)). For `/etc/ssh/auth_principals/ubuntu`, explicitly list `admin` (only the email prefixes allowed to become `ubuntu`).
2. **Scoped `Match User` command (Pattern 1A):** `AuthorizedPrincipalsCommand /bin/echo 'admin'` with `AuthorizedPrincipalsCommandUser nobody` for a single 1-to-1 user mapping.
3. **Avoid the dangerous wildcard pattern:** Cloudflare's docs mention echoing the certificate's own principals (`ssh-keygen -L -f - | grep -A1 Principals`). **Do NOT use that in production**, especially globally — it lets *any* user matching the Access app log in as *any* local account including `root` and bypasses `sshd`-side least privilege (and is fragile if formatting shifts across OpenSSH versions).
4. **Better (Pattern 1B ZTIA):** `connection_rules.ssh.usernames: ["ubuntu"]` with `allow_email_alias: false` enforces exact POSIX username authorization per inline policy (which *can* match `oidc` claim `groups` from `auth.example.org`!).
5. **Best (Pattern 2B Workers CA):** Our own Worker reads `posix_username` and `user_groups` straight from D1 `j7n-sso-db` and mints exact least-privilege OpenSSH cert principals (`["ubuntu"]` or `["j7n-ssh-admins"]`) directly.

---

## 3. Pattern 2 — Direct Workers-Native OIDC SSH Auth (Zero Tunnel/WARP on Data Plane)

Both options below use `auth.example.org` only on the **control plane** (brief HTTPS login/signing), while the **SSH data plane** runs directly over native IPv6 / WireGuard / BGP with zero proxy detour, full `mosh`, `ProxyJump`, `ssh -R`, agent forwarding, X11, and zero 10-hour Gateway disconnect cap.

### 3.1 Option 2A — OpenPubkey (`opkssh`) with `https://auth.example.org`

Verified directly against `github.com/openpubkey/opkssh` and `github.com/openpubkey/openpubkey v0.30.1`:

- **Cryptographic compatibility:** `opkssh` uses `github.com/lestrrat-go/jwx/v3 v3.4.0` and `github.com/openpubkey/openpubkey v0.30.1`, supporting standard **generic OIDC providers** and **`ES256` JWKS verification** out of the box (no `RS256` downgrade needed).
- **How key binding works (PK Token):**
  1. Client (`opkssh login`) generates an ephemeral SSH keypair (`upk` / private key) and constructs Client-Instance Claims (`cic = { "rz": <random>, "upk": <jwk>, "alg": "ES256" }`).
  2. Client passes `nonce = Hash(cic)` in the standard OIDC `/oauth2/authorize` request (with `PKCE S256` via `rp.WithPKCE`).
  3. `auth.example.org` signs the `ES256` `id_token` containing that exact `nonce` — binding the user's ephemeral public key to the IdP identity without modifying OIDC!
  4. `opkssh` wraps the key + compact PK Token inside a self-signed SSH certificate extension named **`openpubkey-pkt`** (default `~/.ssh/id_ecdsa`). OpenSSH `sshd` ignores unknown non-critical extensions (logging a harmless debug/warning line) and delegates trust verification to `AuthorizedKeysCommand`.
  5. Note on `openpubkey-act`: Keep `send_access_token: false` in `~/.opk/config.yml`! Enabling it embeds your bearer `access_token` inside the SSH certificate presented to *every* SSH server you connect to.
- **Server configuration:**
  - `/etc/opk/providers`: `https://auth.example.org <OPKSSH_CLIENT_ID> oidc` (using `oidc` respects `auth.example.org`'s 1h `id_token` expiration; alternatives are `12h`, `24h`, `48h`, `1week`, `oidc_refreshed`).
  - `/etc/opk/auth_id`: supports email, `sub`, and structured custom group rules — e.g. `ubuntu oidc:groups:j7n-access https://auth.example.org` and `root oidc:groups:admins https://auth.example.org`.
  - `/etc/opk/config.yml` (mode `640`, `root:opksshuser`): optional `cache` block (`/var/cache/opkssh`, `max_age: 1h`, `fallback_max_age: 24h`) so logins survive temporary IdP/WAN blips, plus `deny_emails` and `deny_users`.
  - `/etc/ssh/sshd_config`:
    ```sshconfig
    AuthorizedKeysCommand /usr/local/bin/opkssh verify %u %k %t
    AuthorizedKeysCommandUser opksshuser
    ```
  - **Chaining with FreeIPA `/usr/bin/sss_ssh_authorizedkeys`:** On root-controlled domain-joined hosts, replace `AuthorizedKeysCommand` with the reference wrapper [authorized-keys-chain.sh](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/authorized-keys-chain.sh), which invokes `opkssh verify` only for `*-cert-v01@openssh.com` offers (with `timeout 10 ... || true`), then invokes `/usr/bin/sss_ssh_authorizedkeys "$1"` (with `timeout 5 ... || true`). Failures in either backend never lock out the other.
- **Required small extensions to `auth.example.org` v1:**
  - `auth.example.org` v1 requires confidential clients (`client_secret_basic` / `client_secret_post`). For a clean native CLI client without embedding a shared secret, add `token_endpoint_auth_method: "none"` (PKCE-only public client) to `oidc_clients`, or pass a non-sensitive native client secret.
  - Register loopback redirect URIs (`http://localhost:3000/login-callback`, `http://localhost:10001/login-callback`, `http://localhost:11110/login-callback`). Note: consider allowing RFC 8252 ephemeral loopback port matching on `http://127.0.0.1:<port>/login-callback` & `http://localhost:<port>/login-callback`.
  - Ensure `groups` is always included in the `id_token` when scope `profile` or `groups` is requested (already included in `auth.example.org` v1!).
  - Optional: add RFC 8628 `device_authorization_endpoint` to enable `device_flow: true` on headless jumpboxes.
- **Tradeoff vs Option 2B:** Zero CA private key to protect! On the flip side, every target server must install and update the Go `opkssh` binary (and trust its release chain), `sshd` must spawn a subprocess per connection, and `auth.example.org` must be reachable whenever the JWKS cache expires. Also `opkssh` certificates are slightly larger than raw Ed25519 certs and emit unrecognized-extension log lines.

### 3.2 Option 2B — Serverless OpenSSH User CA Inside `auth.example.org` (`POST /api/ssh/sign` + RFC 8628)

Instead of running a Go verifier binary on every SSH server, `auth.example.org` becomes a **zero-dependency OpenSSH Ed25519 User CA**. Servers need **only stock OpenSSH** with a 32-byte public key in `/etc/ssh/ca.pub` — zero extra daemons, zero outbound HTTPS from routers/servers at SSH login time!

#### Cloudflare Workers Web Crypto Verification (`compatibilityDate: "2026-12-19"`)
Checked live against `developers.cloudflare.com/workers/runtime-apis/web-crypto/index.md` and `compatibility-flags/index.md`:
- Standard **Secure Curves `Ed25519`** IS natively supported (`generateKey`, `sign`, `verify`, `importKey`, `exportKey` including `pkcs8`, `jwk`, and `raw` for public keys). Do **not** use the legacy non-standard `NODE-ED25519` identifier (which also disallows raw private-key import).
- **Recommended compatibility flag:** Add `"webcrypto_ed25519_spec_verify"` (becomes default on **`2027-01-12`**, just after our `2026-12-19` date) so any `Ed25519` `verify()` strictly follows W3C Web Crypto rules (returning `false` for small-order points and wrong-length signatures instead of accepting or throwing `OperationError`).

#### Sequence Diagram (Option 2B)

```mermaid
sequenceDiagram
    autonumber
    participant CLI as j7n-ssh CLI<br/>(Local Machine)
    participant Browser as User Browser<br/>(Passkey / U2F / TOTP)
    participant IdP as auth.example.org Worker<br/>(Ed25519 User CA Secret)
    participant D1 as D1 + Sharded DO<br/>(j7n-sso-db / AUTH_COORDINATOR)
    participant Server as Ubuntu / Router sshd<br/>(Direct IPv6 / WireGuard)

    CLI->>CLI: Generate ephemeral Ed25519 keypair<br/>(~/.ssh/j7n_ephemeral_ed25519)
    alt Headless: RFC 8628 Device Flow
        CLI->>IdP: POST /oauth2/device_authorization (client_id, scope="openid ssh:sign")
        IdP->>D1: Store hashed device_code + user_code (TTL 5m)
        IdP-->>CLI: { device_code, user_code, verification_uri_complete }
        CLI->>Browser: Print URL + QR code (or open browser)
        Browser->>IdP: GET /device?user_code=... -> Passkey / U2F / TOTP login
        IdP->>D1: Approve device_code + record amr & user_id
        CLI->>IdP: Poll POST /oauth2/token (grant_type=device_code)
        IdP-->>CLI: Short-lived access_token (scope: ssh:sign, TTL 5m)
    else Desktop: Loopback PKCE S256
        CLI->>Browser: Open /oauth2/authorize (PKCE S256, 127.0.0.1:<port>)
        Browser->>IdP: Passkey / U2F / TOTP login
        IdP-->>CLI: Code -> POST /oauth2/token -> access_token
    end
    CLI->>IdP: POST /api/ssh/sign { publicKey, requestedPrincipals?, ttlSeconds: 3600 }
    IdP->>D1: Load user.posix_username, user_groups -> intersect principals<br/>(require recent auth_time <= 10m for root/admin!)
    IdP->>IdP: Sign ssh-ed25519-cert-v01@openssh.com via Web Crypto Ed25519<br/>(non-empty principals, serial from D1, strict sorted options/ext)
    IdP->>D1: Insert ssh_cert_audit (serial, user_id, principals, amr, valid_before, ip)
    IdP-->>CLI: { certificate, serial, expiresAt }
    CLI->>Server: ssh ubuntu@yngp2 (direct IPv6 / WireGuard — zero Cloudflare proxy!)
    Server-->>CLI: Verified offline via /etc/ssh/ca.pub + auth_principals/%u
```

#### Exact Binary Construction (`PROTOCOL.certkeys v1.19`)
A complete, ~160-line zero-dependency TypeScript implementation is provided at [ssh-cert-helper.ts.example](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/ssh-cert-helper.ts.example) (`.example` suffix keeps it outside `src/` and `tsc`). **Validated locally with Node 24 Web Crypto `Ed25519` + `ssh-keygen -L -f`** (output verified exact cert type, CA fingerprint match, serial `42`, principals `ubuntu` + `j7n-ssh-admins`, `source-address`, and all 5 extensions).

Field order for `ssh-ed25519-cert-v01@openssh.com`:
1. `string "ssh-ed25519-cert-v01@openssh.com"`
2. `string nonce` (32 random bytes from `crypto.getRandomValues`)
3. `string pk` (32 raw Ed25519 public key bytes parsed from client pubkey)
4. `uint64 serial` (monotonic integer from D1/DO for revocation & audit correlation)
5. `uint32 type` (`1` = `SSH_CERT_TYPE_USER`)
6. `string key id` (e.g., `email=admin@j7n.moe,amr=passkey,serial=42`)
7. `string valid principals` (packed length-prefixed UTF-8 strings — **CRITICAL:** reject empty lists! In OpenSSH, zero-length `valid principals` authorizes *any* local user including `root`!)
8. `uint64 valid after` (`now - 60` for clock skew)
9. `uint64 valid before` (`now + 3600`, clamped ≤ `43200`)
10. `string critical options` (lexically sorted `name`/`data` pairs, e.g. optional `source-address`)
11. `string extensions` (lexically sorted: `permit-X11-forwarding` < `permit-agent-forwarding` < `permit-port-forwarding` < `permit-pty` < `permit-user-rc` — ASCII `'X'` precedes `'a'`!)
12. `string reserved` (empty byte string)
13. `string signature key` (`string "ssh-ed25519" || string ca_pk_32bytes`)
14. Sign bytes `0..end` with `crypto.subtle.sign({ name: "Ed25519" }, caPrivateKey, tbs)` → 64-byte raw RFC 8032 signature, then append `string (string "ssh-ed25519" || string sig_64bytes)`.

#### Worker Storage, Secrets, Policy & Revocation Design
- **Workers Secrets (never in D1 or logs):**
  - `SSH_CA_ED25519_PKCS8_B64`: PKCS#8 DER base64 of the Ed25519 User CA private key (imported with `extractable: false`).
  - `SSH_CA_ED25519_PUB_RAW_B64`: 32-byte raw public key base64 (also published at `GET /api/ssh/ca.pub` so host provisioning can curl/pin it).
  - *Rotation:* `/etc/ssh/ca.pub` supports multiple lines, enabling zero-downtime blue/green CA rollover (add new pubkey → flip signing secret → remove old pubkey after max TTL `1h`).
- **D1 Migration (`0002_ssh_ca.sql`, future):**
  - `ALTER TABLE users ADD COLUMN posix_username TEXT;`
  - `ssh_cert_principals` (`group_id`, `principal`, `require_recent_mfa_sec`, `allow_port_forwarding`, `allow_agent_forwarding`, `source_address_cidr`) — maps D1 `user_groups` to least-privilege principals (e.g., `admins` → `j7n-ssh-root` requiring `auth_time` ≤ 600s and `amr` containing `passkey` or `u2f`!).
  - `ssh_cert_audit` (`serial INTEGER PRIMARY KEY AUTOINCREMENT`, `user_id`, `key_id`, `principals_json`, `pubkey_fp`, `amr_json`, `client_ip`, `valid_after`, `valid_before`, `revoked_at`).
  - `device_auth_codes` (or DO-backed atomic storage in `AUTH_COORDINATOR` sharded by `device:<hash>`).
- **Revocation:**
  - Primary defense: **short TTL (1h)** limits blast radius automatically.
  - Immediate revocation: expose `GET /api/ssh/revoked-serials` (or signed OpenSSH KRL via `ssh-keygen -k`) containing unexpired `revoked_at IS NOT NULL` serials for servers to optionally pull into `RevokedKeys /etc/ssh/revoked_keys`.
  - Keep **one separate offline FIDO2 `ed25519-sk` break-glass key** per critical router (`akld1`) so a Cloudflare/Worker outage never locks you out after your 1h cert expires.
- **Threat model caveat:** Storing the SSH CA private key in Cloudflare Workers Secrets means Cloudflare's runtime/account admins are in the TCB (same trust boundary as `auth.example.org`'s `OIDC_SIGNING_PRIVATE_JWK`). For higher assurance, require step-up `uv=true` Passkey/FIDO2 for `root` principals and protect the Cloudflare account with hardware FIDO2 MFA.

---

## 4. Pattern 3 — Alternatives: PAM OAuth2 Device Flow vs Hardware FIDO2 `-sk` Sync

### 4.1 Pattern 3A — PAM OAuth2 Device Flow (`pam_oidc_device` / `pam_oauth2_device`)
- OpenSSH `sshd` sets `AuthenticationMethods keyboard-interactive` + `KbdInteractiveAuthentication yes` (`ChallengeResponseAuthentication yes` on OpenSSH 8.x), calling a C PAM module (`ncsa/pam_oidc_device`, `ICS-MU/pam_oauth2_device`, or `stfc/pam_oauth2_device`).
- On every SSH login, the server requests an RFC 8628 device code from `auth.example.org`, prints the URL + user code (and optional QR code) in the SSH prompt, and polls `/oauth2/token` until browser approval.
- **Why it is usually worse than Pattern 2B / 2A for our fleet:**
  - **Requires interactive keyboard-interactive prompts** on every new TCP connection (poor UX for `scp`, `sftp`, `rsync`, `git+ssh`, Ansible, and VS Code Remote-SSH unless `ControlMaster` multiplexing is kept open).
  - **Zero offline survivability:** If `auth.example.org` or outbound HTTPS from `akld1` fails, **no new SSH logins succeed**.
  - **Higher server maintenance & attack surface:** Compiling/maintaining a C `.so` module in `/lib/security/` inside the PAM stack with `libcurl` + JSON parser; misconfigurations can lock out root/console logins.
  - **Does not support `mosh` seamlessly** without initial interactive SSH bootstrap.
  - **Cannot run on non-root `mila-compute`**.

### 4.2 Pattern 3B — Hardware FIDO2 `ed25519-sk` / `ecdsa-sk` Synced via HTTPS `AuthorizedKeysCommand`
- Users generate hardware-backed, non-exportable SSH keys (`ssh-keygen -t ed25519-sk -O resident -O verify-required` for CTAP2 PIN+touch, or omit `verify-required` for tap-only older keys; use `ecdsa-sk` only if an authenticator lacks Ed25519).
- Users upload public keys to `auth.example.org` (`/account`), authenticated via Passkey/U2F/TOTP.
- Servers run a tiny root-owned cron/systemd timer fetching `https://auth.example.org/api/ssh/authorized-keys?host=<name>` (signed or pinned TLS + Service/Host token) atomically into `/var/cache/j7n-authkeys/<user>` (mode `0644`), served by `AuthorizedKeysCommand` (see step 3 in [authorized-keys-chain.sh](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/authorized-keys-chain.sh)).
- **Strengths:**
  - **Best offline survivability of any centralized pattern:** Cached keys stay valid indefinitely on disk during a Cloudflare/IdP outage (stale-while-error!).
  - **Phishing-resistant hardware MFA per SSH connection** (physical tap/PIN on every login, private key never leaves the YubiKey/FIDO2 chip — stronger per-connection possession than a 1h bearer cert on disk!).
  - **Works on `OpenSSH_8.2p1+`**, `mosh`, `scp`, `sftp`, `ProxyJump`, `ssh -R`, VS Code Remote-SSH, and routers with zero Go binary or C PAM module.
  - **Directly usable on FreeIPA / `mila-compute`** if uploaded to FreeIPA and Mila's `sshd` accepts `sk-ssh-ed25519@openssh.com`!
- **Weaknesses vs Pattern 2B:**
  - Static *public* keys still exist on disk until the next sync/revocation (not ephemeral certificates).
  - Non-interactive automation/cron still needs a separate key or `-O no-touch-required` (less convenient than a 1h cert cached in `ssh-agent` for rapid Ansible/VS Code loops).
  - Deprovisioning lag equals the sync interval (e.g., 5–15 min).

---

## 5. Comparison Matrix

| Dimension | Pattern 1A: Legacy Access SLC (`cloudflared`) | Pattern 1B: ZTIA (`gateway_ca` + WARP) | Pattern 2A: OpenPubkey (`opkssh`) | Pattern 2B: Workers Ed25519 CA (`auth.example.org`) | Pattern 3A: PAM OAuth2 Device (`pam_oidc_device`) | Pattern 3B: FIDO2 `-sk` + HTTPS Cache Sync |
| --- | --- | --- | --- | --- | --- | --- |
| **Data plane path** | CF Edge + Tunnel (TCP/WS) | CF Gateway TCP Proxy + Tunnel | Direct IPv6 / WireGuard / BGP | Direct IPv6 / WireGuard / BGP | Direct IPv6 / WireGuard / BGP | Direct IPv6 / WireGuard / BGP |
| **Latency / Direct IPv6** | Detour via CF edge (worse) | Detour via CF edge (worse) | Native direct IPv6 | Native direct IPv6 | Native direct IPv6 | Native direct IPv6 |
| **`mosh` (UDP)** | No | No | Yes | Yes | Awkward (needs interactive bootstrap) | Yes |
| **`scp` / `sftp` / VS Code** | Yes (via `ProxyCommand`) | Yes (`capabilities` gated; no `-R`, no `ProxyJump`, no agent/X11 fwd, 10h cap) | Yes (all OpenSSH features) | Yes (all OpenSSH features) | Poor (prompts break non-interactive tools; needs `ControlMaster`) | Yes (touch prompt per new conn unless `ControlMaster`) |
| **Static SSH keys eliminated?** | Yes (ephemeral certs) | Yes (ephemeral certs) | Yes (ephemeral PK-token certs) | Yes (1h ephemeral Ed25519 certs) | Yes (no SSH keys) | Public keys synced (hardware-bound private key) |
| **MFA / Passkey / U2F** | Via `auth.example.org` at Access login | Via `auth.example.org` (+ optional proxy PIV/FIDO2) | Via `auth.example.org` at `opkssh login` | Via `auth.example.org` + `auth_time`/`amr` gating | Via `auth.example.org` on every login | Hardware FIDO2 tap/PIN per SSH conn |
| **Offline / CF outage survivability** | **None** (Tunnel + Access required) | **None** (WARP + Gateway + Tunnel required) | High (existing cert + JWKS cache up to `fallback_max_age`) | High for active 1h certs (+ offline `-sk` break-glass) | **None** (IdP required on every SSH) | **Best** (local cache works indefinitely) |
| **Root required on target?** | Yes (`TrustedUserCAKeys`) | Yes (`TrustedUserCAKeys`) | Yes (`AuthorizedKeysCommand`, or user-space `~/.opk` only if root already installed `opkssh`) | Yes (`TrustedUserCAKeys`) | Yes (`/etc/pam.d/sshd` + C `.so`) | Yes for sync (`AuthorizedKeysCommand`); FreeIPA self-service works for static `-sk` upload |
| **Cloudflare plan cost** | Free (up to 50 users) | Free (up to 50 users, 24h logs); Logpush = Enterprise | $0 beyond Workers Free | $0 beyond Workers Free | $0 beyond Workers Free | $0 beyond Workers Free |
| **SSH command logging** | No (legacy) | **Yes** (HPKE encrypted, all plans) | Host `auditd`/journald only | Host `auditd`/journald + D1 cert issuance logs | Host `auditd`/journald | Host `auditd`/journald |
| **Maintenance burden** | Low (but deprecated path) | Medium (WARP client + Split Tunnels + inline apps) | Medium (`opkssh` binary on every server + client) | **Low on servers** (1-line `ca.pub`), ~200 LOC in Worker | High (C PAM module + lockout risk) | Low (tiny systemd timer + cache script) |

---

## 6. Tailored Rollout Recommendations

### 6.1 Archetype 1 — Root-Controlled Ubuntu Servers & Routers (`yngp2`, `mtrl2`, `mtrl6`, `akld1`)

1. **Primary (Phase 1 — Quick Win): Option 2B (Workers Ed25519 User CA in `auth.example.org`)**
   - Deploy `ssh-cert-helper.ts` + `POST /api/ssh/sign` + RFC 8628 device flow in `auth.example.org` (separate future PR after initial SSO stabilizes; enable `"webcrypto_ed25519_spec_verify"` compat flag).
   - Drop [50-j7n-ca.conf](ssh-examples/sshd_config.d/50-j7n-ca.conf) onto `yngp2`, `mtrl2`, `mtrl6`, and `akld1` with `/etc/ssh/ca.pub` + strict `/etc/ssh/auth_principals/%u`.
   - Always test login in a **second SSH session** after `sudo sshd -t && sudo systemctl reload ssh` before disabling password auth or removing legacy keys!
   - Keep **one offline hardware FIDO2 `ed25519-sk` break-glass key** in `authorized_keys` (or Pattern 3B synced cache) on `akld1` / core routers so a Workers/DNS incident cannot strand BGP/WireGuard recovery after the 1h cert expires.
   - Preserves direct IPv6 / WireGuard latency, `mosh`, `ProxyJump`, `ssh -R`, VS Code Remote-SSH, and full OpenSSH feature parity.
2. **Optional Add-On (Phase 2 — High-Audit Hosts Only): Pattern 1B (ZTIA)**
   - Use **only** for specific bastion/jump hosts or sensitive services where you explicitly want Cloudflare HPKE-encrypted SSH command logging or closed inbound port 22. Do **not** route router management (`akld1`) solely through WARP/Tunnel because router recovery requires an out-of-band direct path when upstream transit breaks.
   - Remember: ZTIA requires **inline** policies (not reusable policies) and drops active sessions after ≤10h.
3. **Why not Option 2A (`opkssh`) as primary?** Great if you refuse to hold an Ed25519 CA secret inside Cloudflare Workers, *or* if you want multi-IdP federation (e.g., Google + `auth.example.org` on the same box). Otherwise Option 2B is cleaner because routers (`akld1`) need **zero** Go binary updates and **zero** outbound HTTPS at login time.

### 6.2 Archetype 2 — Non-Root Shared HPC Compute Nodes (`mila-cluster-compute-node-ssh.j7n.me`)

**Hard constraints on Mila Slurm compute nodes:**
- Your job runs unprivileged; `/etc/ssh/sshd_config`, `/etc/pam.d/sshd`, `/usr/bin/sss_ssh_authorizedkeys`, and `pam_slurm_adopt.so` are root-owned by cluster administrators.
- Therefore, **Patterns 1A/1B server-side `TrustedUserCAKeys`, 2A `opkssh`, 2B `j7n-ca`, 3A `pam_oidc_device`, and root `AuthorizedKeysCommand` are ALL impossible** on the cluster-managed `sshd`.
- *(Note on user-space secondary `sshd`)*: Technically, running a private `sshd` bound to `127.0.0.1:2222` inside the Slurm job could load a custom `TrustedUserCAKeys`. **Generally NOT recommended**: it may violate HPC Acceptable Use Policy, bypasses `pam_slurm_adopt.so` job cgroup adoption and cluster audit logging, and complicates job cleanup.

**CRITICAL — Immediate Impact of the `*.j7n.me` BeyondCorp Access Gate on `Host mila-compute`:**
Because `j7n.me Internal Sites (BeyondCorp)` gates `*.j7n.me` with `auto_redirect_to_identity: true` → `https://auth.example.org`:
1. **Interactive sessions (`ssh mila-compute`):** Running `cloudflared access ssh --hostname mila-cluster-compute-node-ssh.j7n.me` now automatically pops your browser to `https://auth.example.org/oauth2/authorize?...`, enforcing Passkey / FIDO U2F / TOTP before opening the tunnel to `localhost:22` on the compute node (cached for the policy's `24h` session duration in `~/.cloudflared/`). Note: verify this works seamlessly after upgrading local `cloudflared` from `2023.4.1` to the latest 2026 release.
2. **Headless / VS Code Remote-SSH / `scp` / `rsync` without browser popups:** Configure a separate host alias (`Host mila-compute-headless` in [ssh_config.snippet](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/ssh_config.snippet)) pointing `ProxyCommand` to [cloudflared-mila-wrapper.sh](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/cloudflared-mila-wrapper.sh), which loads `TUNNEL_SERVICE_TOKEN_ID` and `TUNNEL_SERVICE_TOKEN_SECRET` from a `0600` file (`~/.config/j7n-ssh/service-token.env`) into the environment so secrets never leak in `ps aux` or `~/.ssh/config`. This matches the existing `j7n-cli-service-auth` reusable policy (`decision: "non_identity"`).
3. **Principle of least privilege (recommended follow-up):** Because `j7n-cli-service-auth` is attached to `*.j7n.me`, consider creating a **more-specific exact-hostname Access app** for `mila-cluster-compute-node-ssh.j7n.me` (exact hostnames override wildcards in Cloudflare Access) if you want shorter session duration, stricter group membership, or a dedicated CLI Service Token scoped *only* to Mila SSH rather than every `*.j7n.me` web app!
4. **Inner SSH auth layer (FreeIPA):** Replace legacy static RSA/Ed25519 keys uploaded to FreeIPA with a **hardware FIDO2 `ed25519-sk` key** (`ssh-keygen -t ed25519-sk -O resident -O verify-required`) **if** Mila's cluster `sshd` version (≥8.2p1) and FreeIPA schema accept `sk-ssh-ed25519@openssh.com` (test before deleting your existing FreeIPA key). Note that `cloudflared` itself runs *without* root on the compute node (just forwarding to `localhost:22`).

---

## 7. Reference Configs & Validation Commands

All copy-pasteable templates live under [docs/ssh-examples/](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/) (contain zero real secrets):
- [50-j7n-ca.conf](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/sshd_config.d/50-j7n-ca.conf) — Ubuntu/router `sshd_config.d` drop-in (`TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `PubkeyAcceptedKeyTypes` for OpenSSH 8.2–8.4 / `PubkeyAcceptedAlgorithms` for 8.5+).
- [ssh_config.snippet](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/ssh_config.snippet) — Client `~/.ssh/config` for direct IPv6/WireGuard servers, interactive & headless `mila-compute`, and legacy SLC reference.
- [opkssh-providers.example](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/opkssh-providers.example) — Server `/etc/opk/{providers,auth_id,config.yml}` and client `~/.opk/config.yml` for `auth.example.org`.
- [authorized-keys-chain.sh](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/authorized-keys-chain.sh) — Safe root-owned `AuthorizedKeysCommand` chaining `opkssh verify`, FreeIPA `/usr/bin/sss_ssh_authorizedkeys`, and optional Pattern 3B FIDO2 key cache.
- [ssh-cert-helper.ts.example](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/ssh-cert-helper.ts.example) — Verified Workers Web Crypto `Ed25519` OpenSSH User CA cert signer (`PROTOCOL.certkeys v1.19`).
- [cloudflared-mila-wrapper.sh](file:///home/ubuntu/cf-zero-trust/docs/ssh-examples/cloudflared-mila-wrapper.sh) — Mode `0700` `ProxyCommand` wrapper loading Service Token via environment variables.

Quick verification commands (run on target hosts during future rollout):
```sh
sudo sshd -t && sudo sshd -T -C user=ubuntu | grep -iE 'trustedusercakeys|principals|pubkey|authmethods'
ssh-keygen -L -f ~/.ssh/j7n_ephemeral_ed25519-cert.pub
sudo opkssh audit                                       # if using Option 2A
cloudflared --version                                   # upgrade local 2023.4.1 before rollout
```

---

## 8. Primary Sources (Verified December 2026)

- Cloudflare One — *SSH overview*: `https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/` (modified `2026-10-12`)
- Cloudflare One — *SSH with client-side cloudflared*: `https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-cloudflared-authentication/` (modified `2026-04-17`)
- Cloudflare One — *SSH with Access for Infrastructure (ZTIA)*: `https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-infrastructure-access/` (modified `2026-12-18`)
- Cloudflare One — *Add an infrastructure application*: `https://developers.cloudflare.com/cloudflare-one/access-controls/applications/non-http/infrastructure-apps/`
- Cloudflare One — *Short-lived certificates (legacy)*: `https://developers.cloudflare.com/cloudflare-one/access-controls/applications/non-http/short-lived-certificates-legacy/` (modified `2026-12-07`)
- Cloudflare One — *Browser-rendered SSH*: `https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/ssh-browser-rendering/` (modified `2026-04-17`)
- Cloudflare One — *Gateway Audit SSH EOL (July 15, 2026)*: `https://developers.cloudflare.com/` deprecation notices via `developers.cloudflare.com` search
- Cloudflare Workers — *Web Crypto API (`Ed25519` / `NODE-ED25519`)*: `https://developers.cloudflare.com/workers/runtime-apis/web-crypto/`
- Cloudflare Workers — *Compatibility flags (`webcrypto_ed25519_spec_verify`, default `2027-01-12`)*: `https://developers.cloudflare.com/workers/configuration/compatibility-flags/`
- OpenPubkey SSH — `https://github.com/openpubkey/opkssh` (`go.mod`, `docs/config.md`, `sshcert/sshcert.go`) & `https://github.com/openpubkey/openpubkey` (`v0.30.1`)
- OpenSSH — `PROTOCOL.certkeys` (`V_9_9_P1`, v1.19)
- PAM OAuth2/OIDC Device Flow — `https://github.com/ncsa/pam_oidc_device`, `https://github.com/ICS-MU/pam_oauth2_device`

---

## 9. Deployed Binary-Free Gateway (`beyond-home-ssh-agent` on TCP `:2222`)

For stock OpenSSH clients (`ssh`, `scp`, `sftp`, `rsync`, VS Code Remote-SSH, mobile SSH clients) without installing `j7n-ssh` or `cloudflared`, the routers run the Go daemon **`beyond-home-ssh-agent`** (`agent/`) on public WAN TCP port **`2222`** (keeping `198.51.100.0/24` and `2001:db8::/48` closed in `nftables` `announced_prefix_protection`, and leaving port `22` `sshd` and `/root/.ssh/authorized_keys` untouched):

```sh
ssh -p 2222 root@203.0.113.10
scp -P 2222 ./file root@203.0.113.10:/tmp/
```

- **Auth flow (v2 captive pre-auth session gatekeeper):** Outer `ssh-userauth` verifies only `conn.User()` against `allowedUsers` (`root,ubuntu`), rejecting disallowed users immediately with `&ssh.BannerError{...}` (zero `auth.example.org` sessions created) and letting allowed users proceed without blocking so GUI/mobile clients (such as Termius and Blink) open their monospace terminal viewport immediately. Zero router access is granted (`os/exec` is never imported; `127.0.0.1:22` is not dialed; secondary channels, forwards, and non-keepalive global requests stay blocked on `gateReady`) until the first `"session"` channel receives `"shell"`, `"exec"`, or `"subsystem"`, generates an in-memory ephemeral Ed25519 keypair, calls `POST https://auth.example.org/api/ssh/agent/session` (`Bearer SSH_AGENT_TOKEN`), and receives approval via `POST /api/ssh/agent/wait` (backed by SQLite `ssh_sessions` + instant in-memory waiter wake-up inside `AuthCoordinator` Durable Object).
- **ANSI QR + URL prompt:** Renders a pure-Go ISO/IEC 18004 Byte-mode ECC-M QR code (`agent/internal/qr/`, ported from `src/qr.ts`, v3 `29×29` with 2-module quiet zone → `33` cols × `17` half-block rows, `\x1b[30;107m...\x1b[0m` contrast wrap unless `TERM=dumb`) alongside `https://auth.example.org/ssh/XXXX-YYYY`. For **PTY clients** (`ssh -t`, Termius, Blink), `beyond-home-ssh-agent` replies `true` immediately to the trigger request, emits the QR + URL with `\r\n` on the channel, buffers `window-change` (keeping latest), sends `keepalive@openssh.com` every `10s`, and uses a single stdin reader goroutine supporting `Ctrl+C`/`Ctrl+D`/EOF cancel before seamless handoff. For **non-PTY clients** (`ssh host 'cmd'`, `scp -P 2222`, `sftp -P 2222`, pipes), `triggerReq` stays unanswered and the QR + URL are written with `\n` strictly to `stderr` so `stdin`/`stdout` remain 100% binary-clean (no longer suppressed by `-o LogLevel=ERROR`).
- **Browser approval:** `GET /ssh/:code` requires a trusted SSO session (untrusted OTC sessions are rejected) with fresh MFA (<= 1 hour), displays the router name, target account, SSH client IP, and IP-mismatch warning, and on approval mints a 120s single-session Ed25519 certificate (`via=router-agent,host=<router>`).
- **Local handoff:** `beyond-home-ssh-agent` authenticates to `127.0.0.1:22` verifying the router's own loaded modern host keys (`ed25519`/`ecdsa`/`rsa`, never DSA), zeroes the ephemeral private key, replays buffered `setupReqs` (`pty-req`, `env`, `auth-agent-req@openssh.com`, `x11-req`) plus the latest `window-change`, forwards `triggerReq`, signals `gateReady`, and symmetrically bridges SSH channels, requests, stderr, and half-close EOFs so stock `sshd` handles PAM, `sftp`, `scp`, `-L`/`-R`/`-J`/`-A`, and exit codes.
- **Deployment:** Worker `j7n-sso-idp` version `7f44e191-dffa-433f-b4e4-2e3680fd43df` (unchanged for v2); Ansible role `~/bird-configs/roles/ssh_agent/` & playbook `~/bird-configs/ssh_agent.yml`. v2 is live on 20/20 online routers; pending offline routers on next boot: `ansible-playbook ssh_agent.yml --limit vncv1,tkyo11`.
