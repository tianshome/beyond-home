# beyond-home

Zero-trust BeyondCorp-inspired SSO Identity Provider for Cloudflare Access reverse proxies and SSH, built on Cloudflare Workers, D1, and SQLite-backed Durable Objects, plus a zero-client-binary Go SSH approval gateway (`beyond-home-ssh-agent`).

## Architecture Overview

- **OIDC 1.0 + MFA Identity Provider (`src/`, `migrations/`)**: Serverless Cloudflare Worker (`j7n-sso-idp`) with ES256 signing keys, PKCE `S256`, discoverable Passkeys, FIDO U2F security keys, TOTP + single-use recovery codes, and temporary one-time login codes (OTCs) for untrusted devices.
- **Ed25519 OpenSSH User CA (`src/ssh-ca.ts`, `scripts/j7n-ssh.ts`)**: Issues short-lived OpenSSH user certificates (`ssh-ed25519-cert-v01@openssh.com`) with strict principal authorization, RFC 8628 device flow, and certificate revocation tracking.
- **Zero-Client-Binary SSH Gateway (`agent/`)**: Static Go daemon (`beyond-home-ssh-agent`) running alongside OpenSSH `sshd` (default TCP `:2222` -> `127.0.0.1:22`). Displays an approval URL and pure-Go ANSI QR code inside the SSH session (or on stderr for non-PTY `scp`/`sftp`/`exec` commands), waits for browser MFA approval via Durable Object long-polling, authenticates to local `sshd` with a single-session 120s ephemeral Ed25519 certificate, and bridges channels transparently while keeping port `22` and existing `authorized_keys` untouched.

## One-Line SSH Agent Install & Uninstall

Pre-built static Linux binaries (`amd64`, `arm64`, `armv7`, `riscv64`) and `SHA256SUMS` are published via GitHub Releases by [`.github/workflows/release-ssh-agent.yml`](.github/workflows/release-ssh-agent.yml).

### Install & link interactively (recommended — zero shared tokens)

Run the installer without a token; it downloads `beyond-home-ssh-agent`, auto-detects local login accounts on the host, prints an ANSI QR code and browser link (`https://<idp>/ssh/link/XXXX-XXXX`), lets you choose **Only me** or any identity group you belong to, and writes a unique per-agent token to `/etc/beyond-home-ssh-agent/agent.env` (`0600`) along with isolated `bh-agent.<agentId>.<user>` OpenSSH principal lookup (`AuthorizedPrincipalsCommand` plus `auth_principals/*`). Linked agents enforce `/account` allowed OS users dynamically without restarting the daemon.

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo bash -s -- --idp-url https://auth.example.org
```

Or run directly with the default IdP prompt:

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash
```

Re-running on a host that already has `/etc/beyond-home-ssh-agent/agent.env` upgrades the binary in place while reusing the saved agent ID, IdP URL, and token without re-prompting. Pass `--relink` (or `--link`) to re-register the host in the browser.

You can also link manually via the binary subcommand:

```bash
sudo beyond-home-ssh-agent link -idp-url https://auth.example.org -allowed-users root,ubuntu -write-env /etc/beyond-home-ssh-agent/agent.env
```

Manage linked agents, rename hosts, update allowed OS accounts, change the granted identity group (`Only me` or one of your groups), view agents shared with your groups, or unlink/revoke tokens anytime at **`/account`**.

### Programmatic Access & Dual-Mode Certificate Auth (`:2222`)

Both fleet (global-token) and manually registered (interactively linked) agents run in dual mode when configured with `-ca-pubkey-file` and `-principals-dir` (enabled automatically by `scripts/install.sh` unless `--no-ssh-ca` is passed):
- Uncertified interactive clients fall through immediately to the captive QR/URL browser approval flow.
- Clients presenting a valid CA-signed OpenSSH user certificate (from `j7n-ssh login` or an automation service principal via `sso-admin ssh-service` + `j7n-ssh run`) authenticate silently via `POST /api/ssh/agent/cert-exchange`, which enforces revocation, `source-address`, and (for linked agents) owner/group/`allow_group_root`/`allowed_users` policy before issuing a 120s localhost-pinned upstream cert carrying only `bh-agent.<agentId>.<user>`.
- Service principals can be scoped with standard principals (e.g. `j7n-ssh-ansible-routers`, `j7n-ssh-ansible-ro`, `root`, `ubuntu`) or linked-agent-only principals (`bh-linked.<agentId>.<user>`).

### Install (non-interactive with pre-shared token)

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo bash -s -- --token "<SSH_AGENT_TOKEN>"
```

Or pass the token via environment variable (or download `install.sh` directly from the latest GitHub Release):

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo SSH_AGENT_TOKEN="<SSH_AGENT_TOKEN>" bash

curl -fsSL https://github.com/tianshome/beyond-home/releases/latest/download/install.sh | \
  sudo bash -s -- --token "<SSH_AGENT_TOKEN>"
```

### Common Options

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo bash -s -- \
    --token "<SSH_AGENT_TOKEN>" \
    --idp-url https://auth.example.org \
    --listen :2222 \
    --upstream 127.0.0.1:22 \
    --router-name my-host \
    --allowed-users root,ubuntu \
    --version v0.3.1
```

Useful flags:
- `--link` / `--relink`: force interactive browser agent registration even if `agent.env` already exists
- `--token-file <path>`: read `SSH_AGENT_TOKEN` from a file instead of CLI/env
- `--no-ssh-ca`: skip configuring `/etc/ssh/sshd_config.d/45-beyond-home-ca.conf`, `/etc/ssh/beyond_home_user_ca.pub`, and `/etc/ssh/auth_principals/*`
- `--ca-pubkey-file <path>`: use a local Ed25519 CA public key file instead of fetching `${IDP_URL}/api/ssh/ca.pub`
- `--ca-fingerprint <SHA256:...>`: pin the expected SSH User CA public key fingerprint before configuring `sshd` (installer also enables a 5-minute OpenSSH KRL sync timer fetching `${IDP_URL}/api/ssh/revoked.krl`)
- Shared group access on linked agents disables non-owner `root` approvals by default (`allow_group_root = 0`); owners can opt in on `/ssh/link` or `/account`
- `--build-from-source`: compile from the GitHub source archive locally (requires Go)
- `--binary <path>`: install from a local binary
- `--skip-checksum`: disable `SHA256SUMS` verification (strict verification is enabled by default)
- `--service-name`, `--bin-path`, `--env-dir`: run an isolated side-by-side instance
- `--help`: show all flags and environment variables

### Uninstall

Remove the `beyond-home-ssh-agent` systemd unit, binary, and `/etc/beyond-home-ssh-agent` token directory while leaving port `22` `sshd` and `/root/.ssh/authorized_keys` untouched:

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo bash -s -- --uninstall
```

Add `--purge` to also remove the OpenSSH User CA configuration (`/etc/ssh/sshd_config.d/45-beyond-home-ca.conf`, `/etc/ssh/beyond_home_user_ca.pub`, and `/etc/ssh/auth_principals`, guarded by `sshd -t` rollback):

```bash
curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | \
  sudo bash -s -- --uninstall --purge
```

Add `--keep-config` with `--uninstall` to preserve `/etc/beyond-home-ssh-agent/agent.env`.

## Repository Layout

- `src/`: Cloudflare Worker HTTP routes, OIDC 1.0, WebAuthn/TOTP/OTC handlers, Durable Object coordinator, and Ed25519 SSH CA signing.
- `migrations/`: D1 SQL migrations.
- `test/`: Node 24 test suite (`node --test`).
- `agent/`: Go `beyond-home-ssh-agent` daemon, ANSI QR encoder, unit tests, and cross-compilation `build.sh`.
- `scripts/install.sh`: One-line Linux installer/upgrader/uninstaller for `beyond-home-ssh-agent`.
- `scripts/j7n-ssh.ts`: Ephemeral SSH certificate CLI (Node 24).
- `scripts/sso-admin` / `scripts/sso-admin.ts`: Admin CLI wrapper (auto-detects Node >= 22.18 / NVM or falls back to `esbuild` on Node 20) and implementation for users, invites, password resets, OTCs, and SSH certificate revocation.
- `infra/`: Cloudflare Access / tunnel / secret setup scripts (configured via gitignored `.env.local` and `infra/local.config.json`; see `.env.example` and `infra/local.config.example.json`).
- `docs/`: Architecture blueprint and sanitized SSH configuration examples (`docs/ssh-examples/routers_ssh_config.example`).
- `.github/workflows/`: CI checks (`ci.yml`) and release asset publishing (`release-ssh-agent.yml`).

## Worker Configuration & Development

1. Copy `.env.example` to `.env.local` and `infra/local.config.example.json` to `infra/local.config.json` (both gitignored) and populate your Cloudflare account, zone, and tunnel identifiers. Optionally set `SSO_ACCESS_TEAM_DOMAIN` (defaults to `knownIds.authDomain` in `infra/local.config.json`) to bind `ACCESS_TEAM_DOMAIN` for Cloudflare Access logout/CSP `form-action`.
2. Run local checks (Node >= 24, Go >= 1.24):
   ```bash
   npm ci
   npm run typecheck
   npm test
   bash -n scripts/install.sh
   (cd agent && go test -v ./... && ./build.sh)
   ```
3. Build and deploy the Worker:
   ```bash
   npm run build
   npm run deploy
   ```

## Cutting a New `beyond-home-ssh-agent` Release

Tag a commit with `vX.Y.Z` and push the tag; `.github/workflows/release-ssh-agent.yml` runs tests, builds static Linux binaries (`amd64`, `arm64`, `armv7`, `riscv64`), copies `scripts/install.sh`, generates `SHA256SUMS`, and publishes them to the GitHub Release:

```bash
git tag v0.3.0
git push origin v0.3.0
```
