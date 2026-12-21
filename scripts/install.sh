#!/usr/bin/env bash
set -euo pipefail

# One-line installer / uninstaller for beyond-home-ssh-agent (beyond-home).
# Installs the static Go binary from GitHub Releases (with SHA-256 verification),
# configures the systemd unit, and optionally configures OpenSSH sshd User CA
# trust without touching existing authorized_keys.

DEFAULT_REPO="tianshome/beyond-home"
DEFAULT_IDP_URL="https://auth.example.org"
DEFAULT_LISTEN=":2222"
DEFAULT_UPSTREAM="127.0.0.1:22"
DEFAULT_ALLOWED_USERS="root,ubuntu"
DEFAULT_SERVICE_NAME="beyond-home-ssh-agent"
DEFAULT_BIN_PATH="/usr/local/bin/beyond-home-ssh-agent"
DEFAULT_ENV_DIR="/etc/beyond-home-ssh-agent"
SSH_CA_PUBKEY_DEST="/etc/ssh/beyond_home_user_ca.pub"
SSH_CA_KRL_DEST="/etc/ssh/beyond_home_revoked.krl"
SSH_CA_PRINCIPALS_DIR="/etc/ssh/auth_principals"
SSH_CA_DROPIN_PATH="/etc/ssh/sshd_config.d/45-beyond-home-ca.conf"
AUTHORIZED_KEYS_PATH="/root/.ssh/authorized_keys"

UNINSTALL="${SSH_AGENT_UNINSTALL:-0}"
PURGE=0
KEEP_CONFIG=0
VERIFY=1
SKIP_CHECKSUM=0
BUILD_FROM_SOURCE=0
NO_SSH_CA="${SSH_AGENT_NO_SSH_CA:-0}"
FORCE_LINK="${SSH_AGENT_FORCE_LINK:-0}"

ARG_TOKEN=""
TOKEN_FILE="${SSH_AGENT_TOKEN_FILE:-}"
EXPLICIT_IDP_URL=0
if [ -n "${SSH_AGENT_IDP_URL:-}" ]; then
  EXPLICIT_IDP_URL=1
  IDP_URL="$SSH_AGENT_IDP_URL"
else
  IDP_URL="$DEFAULT_IDP_URL"
fi
LISTEN_ADDR="${SSH_AGENT_LISTEN:-$DEFAULT_LISTEN}"
UPSTREAM_ADDR="${SSH_AGENT_UPSTREAM:-$DEFAULT_UPSTREAM}"
ROUTER_NAME="${SSH_AGENT_ROUTER_NAME:-}"
EXPLICIT_ALLOWED_USERS=0
if [ -n "${SSH_AGENT_ALLOWED_USERS:-}" ]; then
  EXPLICIT_ALLOWED_USERS=1
  ALLOWED_USERS="$SSH_AGENT_ALLOWED_USERS"
else
  ALLOWED_USERS=""
fi
HOST_KEYS="${SSH_AGENT_HOST_KEYS:-}"
VERSION="${SSH_AGENT_VERSION:-latest}"
REPO="${SSH_AGENT_REPO:-$DEFAULT_REPO}"
ARCH=""
LOCAL_BINARY=""
CA_PUBKEY_FILE=""
CA_FINGERPRINT=""
SERVICE_NAME="${SSH_AGENT_SERVICE_NAME:-$DEFAULT_SERVICE_NAME}"
BIN_PATH="${SSH_AGENT_BIN_PATH:-$DEFAULT_BIN_PATH}"
ENV_DIR="${SSH_AGENT_ENV_DIR:-$DEFAULT_ENV_DIR}"

log() {
  printf '[beyond-home-ssh-agent] %s\n' "$*"
}

warn() {
  printf '[beyond-home-ssh-agent] WARNING: %s\n' "$*" >&2
}

die() {
  printf '[beyond-home-ssh-agent] ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Install, upgrade, or uninstall beyond-home-ssh-agent (Zero-Trust SSH URL/QR gateway).

Usage:
  curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash
  curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash -s -- [options]
  curl -fsSL https://github.com/tianshome/beyond-home/releases/latest/download/install.sh | sudo bash -s -- [options]

Uninstall:
  curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash -s -- --uninstall
  curl -fsSL https://raw.githubusercontent.com/tianshome/beyond-home/main/scripts/install.sh | sudo bash -s -- --uninstall --purge

Modes:
  install                  Install or upgrade beyond-home-ssh-agent (default)
  uninstall, --uninstall   Stop/remove service, binary, and token dir (env: SSH_AGENT_UNINSTALL=1)
  --purge, --remove-ssh-ca With --uninstall, also remove sshd User CA drop-in, CA pubkey, and auth_principals
  --keep-config            With --uninstall, preserve <env-dir>/agent.env

Options:
  --token <token>          SSH agent bearer token (env: SSH_AGENT_TOKEN)
  --token-file <path>      Read SSH_AGENT_TOKEN from file (env: SSH_AGENT_TOKEN_FILE)
  --link, --relink         Force interactive browser agent linking (default if no token exists)
  --idp-url <url>          IdP base URL (default: https://auth.example.org; env: SSH_AGENT_IDP_URL)
  --listen <addr>          Gateway TCP listen address (default: :2222; env: SSH_AGENT_LISTEN)
  --upstream <addr>        Local OpenSSH sshd address (default: 127.0.0.1:22; env: SSH_AGENT_UPSTREAM)
  --router-name <name>     Host label shown on approval page (default: hostname; alias: --name)
  --allowed-users <csv>    Permitted login accounts (default: auto-detected local login users; env: SSH_AGENT_ALLOWED_USERS)
  --host-keys <csv>        Override SSH host private key paths (env: SSH_AGENT_HOST_KEYS)
  --version <tag|latest>   Release tag to install (default: latest; env: SSH_AGENT_VERSION)
  --repo <owner/repo>      GitHub repository (default: tianshome/beyond-home; env: SSH_AGENT_REPO)
  --arch <arch>            Override architecture (amd64|arm64|armv7|riscv64)
  --binary <path>          Install from a local binary instead of GitHub Releases
  --build-from-source      Download source archive and build locally with Go
  --skip-checksum          Skip SHA256SUMS verification (enabled by default)
  --no-ssh-ca              Skip configuring OpenSSH sshd User CA trust (env: SSH_AGENT_NO_SSH_CA=1)
  --ca-pubkey-file <path>  Read Ed25519 SSH User CA public key from local file
  --ca-fingerprint <fp>    Pin expected SSH User CA fingerprint (SHA256:...)
  --service-name <name>    systemd unit name (default: beyond-home-ssh-agent; env: SSH_AGENT_SERVICE_NAME)
  --bin-path <path>        Binary destination (default: /usr/local/bin/beyond-home-ssh-agent; env: SSH_AGENT_BIN_PATH)
  --env-dir <dir>          Token env directory (default: /etc/beyond-home-ssh-agent; env: SSH_AGENT_ENV_DIR)
  --no-verify              Skip post-install systemd and SSH banner checks
  -h, --help               Show this help
EOF
}

require_arg() {
  if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
    die "Option $1 requires a non-empty value"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    install)
      UNINSTALL=0
      shift
      ;;
    uninstall|--uninstall)
      UNINSTALL=1
      shift
      ;;
    --purge|--remove-ssh-ca)
      PURGE=1
      shift
      ;;
    --keep-config)
      KEEP_CONFIG=1
      shift
      ;;
    --token)
      require_arg "$@"
      ARG_TOKEN="$2"
      shift 2
      ;;
    --token-file)
      require_arg "$@"
      TOKEN_FILE="$2"
      shift 2
      ;;
    --link|--relink)
      FORCE_LINK=1
      shift
      ;;
    --idp-url)
      require_arg "$@"
      IDP_URL="$2"
      EXPLICIT_IDP_URL=1
      shift 2
      ;;
    --listen)
      require_arg "$@"
      LISTEN_ADDR="$2"
      shift 2
      ;;
    --upstream)
      require_arg "$@"
      UPSTREAM_ADDR="$2"
      shift 2
      ;;
    --router-name|--name)
      require_arg "$@"
      ROUTER_NAME="$2"
      shift 2
      ;;
    --allowed-users)
      require_arg "$@"
      ALLOWED_USERS="$2"
      EXPLICIT_ALLOWED_USERS=1
      shift 2
      ;;
    --host-keys)
      require_arg "$@"
      HOST_KEYS="$2"
      shift 2
      ;;
    --version)
      require_arg "$@"
      VERSION="$2"
      shift 2
      ;;
    --repo)
      require_arg "$@"
      REPO="$2"
      shift 2
      ;;
    --arch)
      require_arg "$@"
      ARCH="$2"
      shift 2
      ;;
    --binary)
      require_arg "$@"
      LOCAL_BINARY="$2"
      shift 2
      ;;
    --build-from-source)
      BUILD_FROM_SOURCE=1
      shift
      ;;
    --skip-checksum)
      SKIP_CHECKSUM=1
      shift
      ;;
    --no-ssh-ca)
      NO_SSH_CA=1
      shift
      ;;
    --ca-pubkey-file)
      require_arg "$@"
      CA_PUBKEY_FILE="$2"
      shift 2
      ;;
    --ca-fingerprint)
      require_arg "$@"
      CA_FINGERPRINT="$2"
      shift 2
      ;;
    --service-name)
      require_arg "$@"
      SERVICE_NAME="$2"
      shift 2
      ;;
    --bin-path)
      require_arg "$@"
      BIN_PATH="$2"
      shift 2
      ;;
    --env-dir)
      require_arg "$@"
      ENV_DIR="$2"
      shift 2
      ;;
    --no-verify)
      VERIFY=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

SERVICE_NAME="${SERVICE_NAME%.service}"
ENV_FILE="${ENV_DIR}/agent.env"
UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
KRL_SYNC_HELPER_PATH="${BIN_PATH}-krl-sync"
KRL_SYNC_SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}-krl-sync.service"
KRL_SYNC_TIMER_PATH="/etc/systemd/system/${SERVICE_NAME}-krl-sync.timer"

# Normalize VERSION tag
if [ "$VERSION" != "latest" ] && [[ "$VERSION" != v* ]]; then
  VERSION="v${VERSION}"
fi

validate_addr_port() {
  local label="$1"
  local val="$2"
  local port=""
  if [[ "$val" =~ ^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]*):([0-9]{1,5})$ ]]; then
    port="${BASH_REMATCH[2]}"
  else
    die "Invalid ${label} '${val}' (expected host:port or :port)."
  fi
  if [ "$((10#$port))" -lt 1 ] || [ "$((10#$port))" -gt 65535 ]; then
    die "Invalid port in ${label} '${val}' (must be 1..65535)."
  fi
}

validate_abs_safe_path() {
  local label="$1"
  local val="$2"
  if ! [[ "$val" =~ ^/[a-zA-Z0-9._/-]+$ ]] || [[ "$val" == *".."* ]]; then
    die "Invalid ${label} '${val}' (must be an absolute path without '..' or special characters)."
  fi
}

validate_idp_url() {
  local raw="$1"
  if [[ "$raw" =~ [[:space:]] ]]; then
    die "--idp-url must not contain whitespace."
  fi
  if [[ "$raw" == https://* ]]; then
    if ! [[ "$raw" =~ ^https://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(:[0-9]{1,5})?(/[^[:space:]?#]*)?$ ]]; then
      die "Invalid --idp-url '${raw}'."
    fi
    return 0
  fi
  if [[ "$raw" =~ ^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[^[:space:]?#]*)?$ ]]; then
    return 0
  fi
  die "--idp-url must use https:// (plain http:// is allowed only for localhost/loopback): '${raw}'"
}

validate_inputs() {
  if ! [[ "$SERVICE_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]] || [[ "$SERVICE_NAME" == *".."* ]]; then
    die "Invalid --service-name '${SERVICE_NAME}'."
  fi
  case "$SERVICE_NAME" in
    ssh|sshd|systemd-journald|systemd-logind|dbus|networking|NetworkManager)
      die "Refusing reserved --service-name '${SERVICE_NAME}'."
      ;;
  esac

  validate_abs_safe_path "--bin-path" "$BIN_PATH"
  case "$BIN_PATH" in
    /|/bin|/bin/*|/usr/bin|/usr/bin/*|/sbin|/sbin/*|/usr/sbin|/usr/sbin/*)
      die "Refusing unsafe --bin-path '${BIN_PATH}'."
      ;;
  esac

  validate_abs_safe_path "--env-dir" "$ENV_DIR"
  case "$ENV_DIR" in
    /|/etc|/usr|/var|/home|/root)
      die "Refusing unsafe --env-dir '${ENV_DIR}'."
      ;;
  esac

  validate_addr_port "--listen" "$LISTEN_ADDR"
  validate_addr_port "--upstream" "$UPSTREAM_ADDR"

  if [ -n "$ROUTER_NAME" ] && ! [[ "$ROUTER_NAME" =~ ^[a-zA-Z0-9._-]{1,64}$ ]]; then
    die "Invalid --router-name '${ROUTER_NAME}'."
  fi

  if [ -n "$ALLOWED_USERS" ] && [ "$ALLOWED_USERS" != "*" ]; then
    local IFS_SAVED="$IFS"
    IFS=','
    local u
    for u in $ALLOWED_USERS; do
      if ! [[ "$u" =~ ^[a-zA-Z0-9._-]{1,32}$ ]]; then
        IFS="$IFS_SAVED"
        die "Invalid username in --allowed-users: '${u}'."
      fi
    done
    IFS="$IFS_SAVED"
  fi

  if [ -n "$HOST_KEYS" ]; then
    local IFS_SAVED="$IFS"
    IFS=','
    local hk
    for hk in $HOST_KEYS; do
      validate_abs_safe_path "--host-keys entry" "$hk"
    done
    IFS="$IFS_SAVED"
  fi

  if ! [[ "$REPO" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]; then
    die "Invalid --repo '${REPO}' (expected owner/repo)."
  fi

  if [ "$VERSION" != "latest" ] && ! [[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([0-9A-Za-z._+-]*)?$ ]]; then
    die "Invalid --version '${VERSION}'."
  fi

  if [ -n "$CA_FINGERPRINT" ] && ! [[ "$CA_FINGERPRINT" =~ ^SHA256:[A-Za-z0-9+/=]{43,44}$ ]]; then
    die "Invalid --ca-fingerprint '${CA_FINGERPRINT}' (expected SHA256:...)."
  fi

  if [ "$EXPLICIT_IDP_URL" -eq 1 ]; then
    validate_idp_url "$IDP_URL"
  fi
}

validate_inputs

# Resolve privilege escalation helper
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  command -v sudo >/dev/null 2>&1 || die "Root privileges or sudo are required."
  SUDO="sudo"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

trim_value() {
  printf '%s' "$1" | tr -d '\r\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//'
}

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    die "Neither sha256sum nor shasum is installed."
  fi
}

compute_sha256_sudo() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    $SUDO sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    $SUDO shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    die "Neither sha256sum nor shasum is installed."
  fi
}

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest" || die "Failed to download ${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url" || die "Failed to download ${url}"
  else
    die "Either curl or wget is required to download files."
  fi
}

find_sshd_bin() {
  if [ -x /usr/sbin/sshd ]; then
    printf '%s' "/usr/sbin/sshd"
  elif command -v sshd >/dev/null 2>&1; then
    command -v sshd
  else
    printf ''
  fi
}

reload_sshd() {
  if ! command -v systemctl >/dev/null 2>&1; then
    return 0
  fi
  if $SUDO systemctl is-active --quiet ssh.service 2>/dev/null; then
    $SUDO systemctl reload ssh.service
    log "Reloaded ssh.service"
  elif $SUDO systemctl is-active --quiet sshd.service 2>/dev/null; then
    $SUDO systemctl reload sshd.service
    log "Reloaded sshd.service"
  fi
}

PRE_AK_EXISTS=0
PRE_AK_SHA=""
record_authorized_keys_pre() {
  if $SUDO test -f "$AUTHORIZED_KEYS_PATH"; then
    PRE_AK_EXISTS=1
    PRE_AK_SHA="$(compute_sha256_sudo "$AUTHORIZED_KEYS_PATH")"
  fi
}

assert_authorized_keys_unchanged() {
  if [ "$PRE_AK_EXISTS" -eq 1 ]; then
    $SUDO test -f "$AUTHORIZED_KEYS_PATH" || die "${AUTHORIZED_KEYS_PATH} disappeared unexpectedly!"
    local post_sha
    post_sha="$(compute_sha256_sudo "$AUTHORIZED_KEYS_PATH")"
    if [ "$post_sha" != "$PRE_AK_SHA" ]; then
      die "${AUTHORIZED_KEYS_PATH} checksum changed unexpectedly!"
    fi
  fi
}

detect_arch() {
  if [ -n "$ARCH" ]; then
    case "$ARCH" in
      amd64|arm64|armv7|riscv64)
        printf '%s' "$ARCH"
        return 0
        ;;
      *)
        die "Unsupported --arch '${ARCH}' (expected: amd64, arm64, armv7, riscv64)"
        ;;
    esac
  fi

  local machine
  machine="$(uname -m)"
  case "$machine" in
    x86_64|amd64)
      printf 'amd64'
      ;;
    aarch64|arm64)
      printf 'arm64'
      ;;
    armv7*|armhf)
      printf 'armv7'
      ;;
    riscv64)
      printf 'riscv64'
      ;;
    *)
      die "Unsupported CPU architecture '${machine}'. Specify --arch (amd64|arm64|armv7|riscv64)."
      ;;
  esac
}

do_uninstall() {
  log "Uninstalling ${SERVICE_NAME}..."
  record_authorized_keys_pre

  if command -v systemctl >/dev/null 2>&1; then
    if $SUDO systemctl list-unit-files "${SERVICE_NAME}-krl-sync.timer" >/dev/null 2>&1; then
      $SUDO systemctl disable --now "${SERVICE_NAME}-krl-sync.timer" >/dev/null 2>&1 || true
    fi
    $SUDO systemctl stop "${SERVICE_NAME}-krl-sync.service" >/dev/null 2>&1 || true
    if $SUDO systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
      $SUDO systemctl disable --now "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
    fi
    $SUDO systemctl stop "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
  fi

  if $SUDO test -f "$UNIT_PATH"; then
    $SUDO rm -f "$UNIT_PATH"
    log "Removed ${UNIT_PATH}"
  fi
  if $SUDO test -f "$KRL_SYNC_TIMER_PATH"; then
    $SUDO rm -f "$KRL_SYNC_TIMER_PATH"
    log "Removed ${KRL_SYNC_TIMER_PATH}"
  fi
  if $SUDO test -f "$KRL_SYNC_SERVICE_PATH"; then
    $SUDO rm -f "$KRL_SYNC_SERVICE_PATH"
    log "Removed ${KRL_SYNC_SERVICE_PATH}"
  fi
  if $SUDO test -f "$KRL_SYNC_HELPER_PATH"; then
    $SUDO rm -f "$KRL_SYNC_HELPER_PATH"
    log "Removed ${KRL_SYNC_HELPER_PATH}"
  fi

  if command -v systemctl >/dev/null 2>&1; then
    $SUDO systemctl daemon-reload >/dev/null 2>&1 || true
    $SUDO systemctl reset-failed "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
  fi

  if $SUDO test -f "$BIN_PATH"; then
    $SUDO rm -f "$BIN_PATH"
    log "Removed ${BIN_PATH}"
  fi

  local saved_agent_id=""
  if $SUDO test -f "$ENV_FILE"; then
    local id_line
    id_line="$($SUDO grep -E '^[[:space:]]*SSH_AGENT_ID=' "$ENV_FILE" | tail -n 1 || true)"
    if [ -n "$id_line" ]; then
      saved_agent_id="$(trim_value "${id_line#*=}")"
    fi
  fi

  if [ "$KEEP_CONFIG" -eq 1 ]; then
    log "Preserved ${ENV_DIR} (--keep-config)"
  elif $SUDO test -d "$ENV_DIR"; then
    $SUDO rm -rf "$ENV_DIR"
    log "Removed ${ENV_DIR}"
  fi

  if [ "$PURGE" -eq 0 ] && [ -n "$saved_agent_id" ] && $SUDO test -d "$SSH_CA_PRINCIPALS_DIR"; then
    local pfile
    while IFS= read -r pfile; do
      [ -n "$pfile" ] || continue
      if $SUDO grep -Eq "^bh-agent\.${saved_agent_id}\." "$pfile" 2>/dev/null; then
        $SUDO grep -Ev "^bh-agent\.${saved_agent_id}\." "$pfile" > "$TMP_DIR/pfile.clean" || true
        $SUDO install -m 0644 -o root -g root "$TMP_DIR/pfile.clean" "$pfile"
        log "Removed bh-agent.${saved_agent_id}.* principals from ${pfile}"
      fi
    done < <($SUDO find "$SSH_CA_PRINCIPALS_DIR" -maxdepth 1 -type f 2>/dev/null || true)
  elif [ "$PURGE" -eq 0 ] && [ -z "$saved_agent_id" ] && $SUDO test -d "$SSH_CA_PRINCIPALS_DIR"; then
    local legacy_user pfile
    for legacy_user in root ubuntu; do
      pfile="${SSH_CA_PRINCIPALS_DIR}/${legacy_user}"
      if $SUDO test -f "$pfile" && $SUDO grep -Eq '^(j7n-ssh-root|j7n-ssh-admins)$' "$pfile" 2>/dev/null; then
        $SUDO grep -Ev '^(j7n-ssh-root|j7n-ssh-admins)$' "$pfile" > "$TMP_DIR/pfile.clean" || true
        $SUDO install -m 0644 -o root -g root "$TMP_DIR/pfile.clean" "$pfile"
        log "Removed legacy shared-token principals (j7n-ssh-root/j7n-ssh-admins) from ${pfile}"
      fi
    done
  fi

  if [ "$PURGE" -eq 1 ]; then
    local sshd_bin
    sshd_bin="$(find_sshd_bin)"
    local had_dropin=0 had_ca=0 had_krl=0 had_principals=0
    local backup_dir="$TMP_DIR/ssh-backup"
    mkdir -p "$backup_dir"

    if $SUDO test -f "$SSH_CA_DROPIN_PATH"; then
      had_dropin=1
      $SUDO cp -a "$SSH_CA_DROPIN_PATH" "$backup_dir/45-beyond-home-ca.conf"
    fi
    if $SUDO test -f "$SSH_CA_PUBKEY_DEST"; then
      had_ca=1
      $SUDO cp -a "$SSH_CA_PUBKEY_DEST" "$backup_dir/beyond_home_user_ca.pub"
    fi
    if $SUDO test -f "$SSH_CA_KRL_DEST"; then
      had_krl=1
      $SUDO cp -a "$SSH_CA_KRL_DEST" "$backup_dir/beyond_home_revoked.krl"
    fi
    if $SUDO test -d "$SSH_CA_PRINCIPALS_DIR"; then
      had_principals=1
      $SUDO cp -a "$SSH_CA_PRINCIPALS_DIR" "$backup_dir/auth_principals"
    fi

    if [ "$had_dropin" -eq 1 ] || [ "$had_ca" -eq 1 ] || [ "$had_krl" -eq 1 ] || [ "$had_principals" -eq 1 ]; then
      $SUDO rm -f "$SSH_CA_DROPIN_PATH" "$SSH_CA_PUBKEY_DEST" "$SSH_CA_KRL_DEST"
      $SUDO rm -rf "$SSH_CA_PRINCIPALS_DIR"

      if [ -n "$sshd_bin" ]; then
        if ! $SUDO "$sshd_bin" -t >/dev/null 2>&1; then
          warn "sshd -t failed after removing SSH CA files; restoring backup."
          if [ "$had_dropin" -eq 1 ]; then
            $SUDO cp -a "$backup_dir/45-beyond-home-ca.conf" "$SSH_CA_DROPIN_PATH"
          fi
          if [ "$had_ca" -eq 1 ]; then
            $SUDO cp -a "$backup_dir/beyond_home_user_ca.pub" "$SSH_CA_PUBKEY_DEST"
          fi
          if [ "$had_krl" -eq 1 ]; then
            $SUDO cp -a "$backup_dir/beyond_home_revoked.krl" "$SSH_CA_KRL_DEST"
          fi
          if [ "$had_principals" -eq 1 ]; then
            $SUDO rm -rf "$SSH_CA_PRINCIPALS_DIR"
            $SUDO cp -a "$backup_dir/auth_principals" "$SSH_CA_PRINCIPALS_DIR"
          fi
          die "Restored sshd CA configuration because sshd -t failed during purge."
        fi
        reload_sshd
      fi
      log "Purged OpenSSH User CA configuration (${SSH_CA_DROPIN_PATH}, ${SSH_CA_PUBKEY_DEST}, ${SSH_CA_KRL_DEST}, ${SSH_CA_PRINCIPALS_DIR})"
    else
      log "No OpenSSH User CA files found to purge."
    fi
  elif $SUDO test -f "$SSH_CA_DROPIN_PATH"; then
    if $SUDO grep -Eq '^[[:space:]]*AuthorizedPrincipalsCommand(User)?[[:space:]]' "$SSH_CA_DROPIN_PATH" 2>/dev/null; then
      local sshd_bin
      sshd_bin="$(find_sshd_bin)"
      $SUDO cp -a "$SSH_CA_DROPIN_PATH" "$TMP_DIR/45-beyond-home-ca.conf.prev"
      $SUDO grep -Ev '^[[:space:]]*AuthorizedPrincipalsCommand(User)?[[:space:]]' "$SSH_CA_DROPIN_PATH" > "$TMP_DIR/45-beyond-home-ca.conf.clean" || true
      $SUDO install -m 0644 -o root -g root "$TMP_DIR/45-beyond-home-ca.conf.clean" "$SSH_CA_DROPIN_PATH"
      if [ -n "$sshd_bin" ] && ! $SUDO "$sshd_bin" -t >/dev/null 2>&1; then
        $SUDO cp -a "$TMP_DIR/45-beyond-home-ca.conf.prev" "$SSH_CA_DROPIN_PATH"
        warn "Restored ${SSH_CA_DROPIN_PATH} because sshd -t failed after removing AuthorizedPrincipalsCommand."
      else
        reload_sshd
        log "Removed AuthorizedPrincipalsCommand from ${SSH_CA_DROPIN_PATH}"
      fi
    fi
    log "Note: port-22 sshd User CA config (${SSH_CA_DROPIN_PATH}) was preserved. Re-run with --purge to remove it too."
  fi

  assert_authorized_keys_unchanged
  log "Uninstall complete."
}

if [ "$UNINSTALL" -eq 1 ]; then
  do_uninstall
  exit 0
fi

# --- Install / Upgrade Mode ---
[ "$(uname -s)" = "Linux" ] || die "This installer supports Linux hosts with systemd."
command -v systemctl >/dev/null 2>&1 || die "systemctl is required to manage the ${SERVICE_NAME} service."

HAS_NON_INTERACTIVE_TOKEN=0
if [ -n "$ARG_TOKEN" ] || [ -n "${SSH_AGENT_TOKEN:-}" ] || [ -n "$TOKEN_FILE" ]; then
  HAS_NON_INTERACTIVE_TOKEN=1
fi

resolve_idp_url() {
  local url="$IDP_URL"
  if [ "$EXPLICIT_IDP_URL" -eq 0 ]; then
    local existing_url=""
    if $SUDO test -f "$ENV_FILE"; then
      local line
      line="$($SUDO grep -E '^[[:space:]]*SSH_AGENT_IDP_URL=' "$ENV_FILE" | tail -n 1 || true)"
      if [ -n "$line" ]; then
        existing_url="$(trim_value "${line#*=}")"
      fi
    fi

    if [ -n "$existing_url" ]; then
      url="$existing_url"
    elif [ -r /dev/tty ] && [ -w /dev/tty ] && [ "$HAS_NON_INTERACTIVE_TOKEN" -eq 0 ]; then
      local prompted_url=""
      printf 'Enter IdP URL [%s]: ' "$DEFAULT_IDP_URL" > /dev/tty
      IFS= read -r prompted_url < /dev/tty || true
      prompted_url="$(trim_value "$prompted_url")"
      url="${prompted_url:-$DEFAULT_IDP_URL}"
    else
      url="$DEFAULT_IDP_URL"
    fi
  fi

  url="$(trim_value "$url")"
  while [[ "$url" == */ ]]; do
    url="${url%/}"
  done

  validate_idp_url "$url"
  printf '%s' "$url"
}

if [ -z "$ROUTER_NAME" ]; then
  ROUTER_NAME="$(hostname -s 2>/dev/null || hostname)"
fi
ROUTER_NAME="$(trim_value "$ROUTER_NAME")"
if [ -z "$ROUTER_NAME" ] || ! [[ "$ROUTER_NAME" =~ ^[a-zA-Z0-9._-]{1,64}$ ]]; then
  die "Invalid hostname '${ROUTER_NAME}'; pass --router-name."
fi

# Resolve existing SSH_AGENT_ID / SSH_AGENT_TOKEN without exposing secrets in argv/ps output
read_env_var() {
  local key="$1"
  if $SUDO test -f "$ENV_FILE"; then
    local line
    line="$($SUDO grep -E "^[[:space:]]*${key}=" "$ENV_FILE" | tail -n 1 || true)"
    if [ -n "$line" ]; then
      trim_value "${line#*=}"
    fi
  fi
}

resolve_existing_or_explicit_token() {
  local tok=""
  if [ -n "$ARG_TOKEN" ]; then
    tok="$ARG_TOKEN"
  elif [ -n "${SSH_AGENT_TOKEN:-}" ]; then
    tok="$SSH_AGENT_TOKEN"
  elif [ -n "$TOKEN_FILE" ]; then
    $SUDO test -f "$TOKEN_FILE" || die "--token-file not found: ${TOKEN_FILE}"
    tok="$($SUDO cat "$TOKEN_FILE")"
  elif $SUDO test -f "$ENV_FILE"; then
    tok="$(read_env_var "SSH_AGENT_TOKEN")"
  fi
  trim_value "$tok"
}

merge_csv_users() {
  local max_count=32
  local seen=","
  local out=""
  local count=0
  local arg raw u
  local IFS_SAVED="$IFS"
  for arg in "$@"; do
    IFS=','
    for raw in $arg; do
      u="$(trim_value "$raw")"
      [ -n "$u" ] || continue
      [ "$u" = "*" ] && continue
      if ! printf '%s' "$u" | grep -Eq '^[a-zA-Z0-9._-]{1,32}$'; then
        continue
      fi
      case "$seen" in
        *",${u},"*) continue ;;
      esac
      seen="${seen}${u},"
      if [ -n "$out" ]; then
        out="${out},${u}"
      else
        out="$u"
      fi
      count=$((count + 1))
      if [ "$count" -ge "$max_count" ]; then
        IFS="$IFS_SAVED"
        printf '%s' "$out"
        return 0
      fi
    done
    IFS="$IFS_SAVED"
  done
  IFS="$IFS_SAVED"
  printf '%s' "$out"
}

detect_local_login_users() {
  local candidates="root"
  if [ -n "${SUDO_USER:-}" ]; then
    candidates="${candidates},${SUDO_USER}"
  fi

  local passwd_data=""
  if command -v getent >/dev/null 2>&1; then
    passwd_data="$(getent passwd 2>/dev/null || true)"
  fi
  if [ -z "$passwd_data" ] && [ -r /etc/passwd ]; then
    passwd_data="$(cat /etc/passwd 2>/dev/null || true)"
  fi

  if [ -n "$passwd_data" ]; then
    local ubuntu_line
    ubuntu_line="$(printf '%s\n' "$passwd_data" | awk -F: '$1 == "ubuntu" {print $1; exit}')"
    if [ -n "$ubuntu_line" ]; then
      candidates="${candidates},ubuntu"
    fi
    local human_users
    human_users="$(printf '%s\n' "$passwd_data" | awk -F: '($3 + 0) >= 1000 && ($3 + 0) < 65534 && $7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1}' | paste -sd, - 2>/dev/null || true)"
    if [ -n "$human_users" ]; then
      candidates="${candidates},${human_users}"
    fi
  fi

  local merged
  merged="$(merge_csv_users "$candidates")"
  # Cap auto-detected link prefill list to 16 entries for /api/ssh/agent/link/start
  local capped=""
  capped="$(printf '%s' "$merged" | awk -F, '{out=""; n=(NF<16?NF:16); for(i=1;i<=n;i++){if($i!=""){out=(out==""?$i:out","$i)}} print out}')"
  if [ -z "$capped" ]; then
    capped="$DEFAULT_ALLOWED_USERS"
  fi
  printf '%s' "$capped"
}

setup_ssh_ca() {
  local sshd_bin
  sshd_bin="$(find_sshd_bin)"
  if [ -z "$sshd_bin" ]; then
    die "sshd binary not found. Install OpenSSH server or re-run with --no-ssh-ca."
  fi

  local ca_tmp="$TMP_DIR/ca.pub"
  if [ -n "$CA_PUBKEY_FILE" ]; then
    [ -f "$CA_PUBKEY_FILE" ] || die "--ca-pubkey-file not found: ${CA_PUBKEY_FILE}"
    cp "$CA_PUBKEY_FILE" "$ca_tmp"
  else
    log "Fetching SSH User CA public key from ${IDP_URL}/api/ssh/ca.pub..."
    download_file "${IDP_URL}/api/ssh/ca.pub" "$ca_tmp"
  fi

  local ca_line
  ca_line="$(grep -m 1 -E '^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5' "$ca_tmp" || true)"
  if [ -z "$ca_line" ]; then
    die "Invalid or missing ssh-ed25519 CA public key (expected line starting with 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5')."
  fi
  printf '%s\n' "$ca_line" > "$ca_tmp"

  if command -v ssh-keygen >/dev/null 2>&1; then
    local ca_fp
    ca_fp="$(ssh-keygen -lf "$ca_tmp" | awk '{print $2}')"
    log "SSH User CA fingerprint: ${ca_fp}"
    if [ -n "$CA_FINGERPRINT" ] && [ "$ca_fp" != "$CA_FINGERPRINT" ]; then
      die "CA fingerprint mismatch: expected ${CA_FINGERPRINT}, got ${ca_fp}"
    fi
  elif [ -n "$CA_FINGERPRINT" ]; then
    die "ssh-keygen is required to verify --ca-fingerprint."
  fi

  $SUDO test -f /etc/ssh/sshd_config || die "/etc/ssh/sshd_config not found; re-run with --no-ssh-ca."

  if ! $SUDO grep -iEq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf([[:space:]]|$)' /etc/ssh/sshd_config; then
    die "/etc/ssh/sshd_config does not contain 'Include /etc/ssh/sshd_config.d/*.conf'. Configure it manually or re-run with --no-ssh-ca."
  fi

  if $SUDO grep -iEn '^[[:space:]]*(TrustedUserCAKeys|AuthorizedPrincipalsFile|AuthorizedPrincipalsCommand)[[:space:]]' /etc/ssh/sshd_config >/dev/null 2>&1; then
    die "/etc/ssh/sshd_config already defines TrustedUserCAKeys, AuthorizedPrincipalsFile, or AuthorizedPrincipalsCommand. Resolve manually or re-run with --no-ssh-ca."
  fi

  local other_conf
  while IFS= read -r other_conf; do
    [ -n "$other_conf" ] || continue
    [ "$other_conf" = "$SSH_CA_DROPIN_PATH" ] && continue
    if $SUDO grep -iEn '^[[:space:]]*(TrustedUserCAKeys|AuthorizedPrincipalsFile|AuthorizedPrincipalsCommand)[[:space:]]' "$other_conf" >/dev/null 2>&1; then
      die "Conflicting TrustedUserCAKeys, AuthorizedPrincipalsFile, or AuthorizedPrincipalsCommand in ${other_conf}. Resolve manually or re-run with --no-ssh-ca."
    fi
  done < <($SUDO find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' 2>/dev/null || true)

  $SUDO install -m 0644 -o root -g root "$ca_tmp" "$SSH_CA_PUBKEY_DEST"
  $SUDO install -d -m 0755 -o root -g root "$SSH_CA_PRINCIPALS_DIR"

  local principal_users=""
  if [ -n "$AGENT_ID" ]; then
    principal_users="$(merge_csv_users "$ALLOWED_USERS" "$DETECTED_LOCAL_USERS")"
  elif [ "$ALLOWED_USERS" = "*" ]; then
    principal_users="$DETECTED_LOCAL_USERS"
  else
    principal_users="$ALLOWED_USERS"
  fi

  local IFS_SAVED="$IFS"
  IFS=','
  for raw_user in $principal_users; do
    local u
    u="$(trim_value "$raw_user")"
    [ -n "$u" ] || continue
    if ! printf '%s' "$u" | grep -Eq '^[a-zA-Z0-9._-]+$'; then
      IFS="$IFS_SAVED"
      die "Invalid username in --allowed-users: '${u}'"
    fi

    local pfile="${SSH_CA_PRINCIPALS_DIR}/${u}"
    if ! $SUDO test -f "$pfile"; then
      $SUDO install -m 0644 -o root -g root /dev/null "$pfile"
    fi

    if [ -n "$AGENT_ID" ]; then
      # Strip stale bh-agent.* entries and legacy global shared-token principals
      if $SUDO grep -Eq '^(bh-agent\.[a-z0-9]+\.|j7n-ssh-root$|j7n-ssh-admins$|j7n-ssh-ansible-routers$|j7n-ssh-ansible-ro$)' "$pfile" 2>/dev/null; then
        $SUDO grep -Ev '^(bh-agent\.[a-z0-9]+\.|j7n-ssh-root$|j7n-ssh-admins$|j7n-ssh-ansible-routers$|j7n-ssh-ansible-ro$)' "$pfile" > "$TMP_DIR/pfile.clean" || true
        $SUDO install -m 0644 -o root -g root "$TMP_DIR/pfile.clean" "$pfile"
      fi
      local scoped_principal="bh-agent.${AGENT_ID}.${u}"
      if ! $SUDO grep -Fqx "$scoped_principal" "$pfile" 2>/dev/null; then
        printf '%s\n' "$scoped_principal" | $SUDO tee -a "$pfile" >/dev/null
      fi
    else
      local req_principals=()
      if [ "$u" = "root" ]; then
        req_principals=("j7n-ssh-root")
      elif [ "$u" = "ubuntu" ]; then
        req_principals=("ubuntu" "j7n-ssh-admins")
      else
        req_principals=("$u" "j7n-ssh-admins")
      fi

      local p
      for p in "${req_principals[@]}"; do
        if ! $SUDO grep -Fqx "$p" "$pfile" 2>/dev/null; then
          printf '%s\n' "$p" | $SUDO tee -a "$pfile" >/dev/null
        fi
      done
    fi
    $SUDO chown root:root "$pfile"
    $SUDO chmod 0644 "$pfile"
  done
  IFS="$IFS_SAVED"

  # Strip legacy global principals from root/ubuntu even if not in linked allowed list
  if [ -n "$AGENT_ID" ]; then
    local legacy_user lpfile
    for legacy_user in root ubuntu; do
      lpfile="${SSH_CA_PRINCIPALS_DIR}/${legacy_user}"
      if $SUDO test -f "$lpfile" && $SUDO grep -Eq '^(j7n-ssh-root|j7n-ssh-admins|j7n-ssh-ansible-routers|j7n-ssh-ansible-ro)$' "$lpfile" 2>/dev/null; then
        $SUDO grep -Ev '^(j7n-ssh-root|j7n-ssh-admins|j7n-ssh-ansible-routers|j7n-ssh-ansible-ro)$' "$lpfile" > "$TMP_DIR/pfile.clean" || true
        $SUDO install -m 0644 -o root -g root "$TMP_DIR/pfile.clean" "$lpfile"
      fi
    done
  fi

  sync_krl_once

  local had_prev_dropin=0
  if $SUDO test -f "$SSH_CA_DROPIN_PATH"; then
    had_prev_dropin=1
    $SUDO cp -a "$SSH_CA_DROPIN_PATH" "$TMP_DIR/45-beyond-home-ca.conf.prev"
  fi

  $SUDO install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d
  cat <<'EOF' > "$TMP_DIR/45-beyond-home-ca.conf.base"
# Managed by beyond-home scripts/install.sh — preserves existing authorized_keys.
# Do NOT set PubkeyAcceptedKeyTypes / PubkeyAcceptedAlgorithms here so legacy
# authorized_keys continue to work.
PubkeyAuthentication yes
TrustedUserCAKeys /etc/ssh/beyond_home_user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
RevokedKeys /etc/ssh/beyond_home_revoked.krl
EOF

  local used_principals_cmd=0
  if [ -n "$AGENT_ID" ] && [[ "$AGENT_ID" =~ ^[a-z0-9]+$ ]] && [[ "$BIN_PATH" != *[[:space:]]* ]]; then
    local cmd_user="root"
    if id -u nobody >/dev/null 2>&1; then
      cmd_user="nobody"
    fi
    cat "$TMP_DIR/45-beyond-home-ca.conf.base" > "$TMP_DIR/45-beyond-home-ca.conf"
    cat <<EOF >> "$TMP_DIR/45-beyond-home-ca.conf"
AuthorizedPrincipalsCommand ${BIN_PATH} -authorized-principals -agent-id ${AGENT_ID} %u
AuthorizedPrincipalsCommandUser ${cmd_user}
EOF
    $SUDO install -m 0644 -o root -g root "$TMP_DIR/45-beyond-home-ca.conf" "$SSH_CA_DROPIN_PATH"
    if $SUDO "$sshd_bin" -t >/dev/null 2>&1; then
      used_principals_cmd=1
    else
      warn "sshd -t rejected AuthorizedPrincipalsCommand with ${BIN_PATH}; falling back to static AuthorizedPrincipalsFile."
    fi
  fi

  if [ "$used_principals_cmd" -eq 0 ]; then
    $SUDO install -m 0644 -o root -g root "$TMP_DIR/45-beyond-home-ca.conf.base" "$SSH_CA_DROPIN_PATH"
    if ! $SUDO "$sshd_bin" -t >/dev/null 2>&1; then
      if [ "$had_prev_dropin" -eq 1 ]; then
        $SUDO cp -a "$TMP_DIR/45-beyond-home-ca.conf.prev" "$SSH_CA_DROPIN_PATH"
      else
        $SUDO rm -f "$SSH_CA_DROPIN_PATH"
      fi
      die "sshd -t failed after writing ${SSH_CA_DROPIN_PATH}; rolled back without reloading sshd."
    fi
  fi

  reload_sshd
  write_krl_sync_units
  log "Configured OpenSSH User CA trust (${SSH_CA_DROPIN_PATH})."
}

sync_krl_once() {
  local krl_tmp="$TMP_DIR/revoked.krl"
  log "Fetching OpenSSH revocation list (KRL) from ${IDP_URL}/api/ssh/revoked.krl..."
  download_file "${IDP_URL}/api/ssh/revoked.krl" "$krl_tmp"
  local magic_hex
  magic_hex="$(head -c 8 "$krl_tmp" | od -An -tx1 | tr -d ' \n')"
  if [ "$magic_hex" != "5353484b524c0a00" ]; then
    die "Downloaded KRL failed SSHKRL magic header check (got '${magic_hex}')."
  fi
  $SUDO install -m 0644 -o root -g root "$krl_tmp" "${SSH_CA_KRL_DEST}.tmp.$$"
  $SUDO mv -f "${SSH_CA_KRL_DEST}.tmp.$$" "$SSH_CA_KRL_DEST"
  log "Updated ${SSH_CA_KRL_DEST}."
}

write_krl_sync_units() {
  local krl_url="${IDP_URL}/api/ssh/revoked.krl"
  local helper_tmp="$TMP_DIR/${SERVICE_NAME}-krl-sync"
  local svc_tmp="$TMP_DIR/${SERVICE_NAME}-krl-sync.service"
  local timer_tmp="$TMP_DIR/${SERVICE_NAME}-krl-sync.timer"
  local proto_flag="=https"
  if [[ "$IDP_URL" == http://* ]]; then
    proto_flag="=http,https"
  fi
  {
    printf '%s\n' '#!/usr/bin/env bash'
    printf 'KRL_URL=%q\n' "$krl_url"
    printf 'KRL_DEST=%q\n' "$SSH_CA_KRL_DEST"
    printf 'PROTO_FLAG=%q\n' "$proto_flag"
    cat <<'EOF'
set -euo pipefail
tmp="$(mktemp /etc/ssh/.beyond_home_krl.XXXXXX)"
trap 'rm -f "$tmp"' EXIT
curl -fsS --max-redirs 0 --proto "$PROTO_FLAG" "$KRL_URL" -o "$tmp"
magic_hex="$(head -c 8 "$tmp" | od -An -tx1 | tr -d ' \n')"
if [ "$magic_hex" != "5353484b524c0a00" ]; then
  echo "Invalid KRL magic header: ${magic_hex}" >&2
  exit 1
fi
chmod 0644 "$tmp"
mv -f "$tmp" "$KRL_DEST"
EOF
  } > "$helper_tmp"
  cat <<EOF > "$svc_tmp"
[Unit]
Description=Sync Beyond-Home OpenSSH KRL revocation list
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${KRL_SYNC_HELPER_PATH}
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
EOF
  cat <<EOF > "$timer_tmp"
[Unit]
Description=Periodic sync for Beyond-Home OpenSSH KRL revocation list

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF
  $SUDO install -m 0755 -o root -g root "$helper_tmp" "$KRL_SYNC_HELPER_PATH"
  $SUDO install -m 0644 -o root -g root "$svc_tmp" "$KRL_SYNC_SERVICE_PATH"
  $SUDO install -m 0644 -o root -g root "$timer_tmp" "$KRL_SYNC_TIMER_PATH"
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now "${SERVICE_NAME}-krl-sync.timer" >/dev/null
  log "Enabled periodic KRL sync timer (${SERVICE_NAME}-krl-sync.timer)."
}

acquire_binary() {
  local target_arch="$1"
  local out_bin="$TMP_DIR/beyond-home-ssh-agent"

  if [ -n "$LOCAL_BINARY" ]; then
    [ -f "$LOCAL_BINARY" ] || die "--binary not found: ${LOCAL_BINARY}"
    cp "$LOCAL_BINARY" "$out_bin"
    chmod 0755 "$out_bin"
    log "Using local binary: ${LOCAL_BINARY}"
    return 0
  fi

  if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
    command -v go >/dev/null 2>&1 || die "Go toolchain is required for --build-from-source."
    command -v tar >/dev/null 2>&1 || die "tar is required for --build-from-source."

    local archive_url build_ver
    if [ "$VERSION" = "latest" ]; then
      archive_url="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
      build_ver="main"
    else
      archive_url="https://github.com/${REPO}/archive/refs/tags/${VERSION}.tar.gz"
      build_ver="$VERSION"
    fi

    log "Downloading source archive ${archive_url}..."
    download_file "$archive_url" "$TMP_DIR/src.tar.gz"
    mkdir -p "$TMP_DIR/src"
    tar -xzf "$TMP_DIR/src.tar.gz" -C "$TMP_DIR/src" --strip-components=1

    local agent_dir="$TMP_DIR/src/agent"
    [ -d "$agent_dir" ] || die "Source archive does not contain agent/ directory."

    log "Building beyond-home-ssh-agent (${build_ver}) for linux/${target_arch}..."
    local goarch="$target_arch"
    local goarm=""
    if [ "$target_arch" = "armv7" ]; then
      goarch="arm"
      goarm="7"
    fi
    (
      cd "$agent_dir"
      if [ -n "$goarm" ]; then
        CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" \
          go build -trimpath -ldflags="-s -w -X main.version=${build_ver}" -o "$out_bin" ./cmd/beyond-home-ssh-agent
      else
        CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
          go build -trimpath -ldflags="-s -w -X main.version=${build_ver}" -o "$out_bin" ./cmd/beyond-home-ssh-agent
      fi
    )
    chmod 0755 "$out_bin"
    return 0
  fi

  local asset_name="beyond-home-ssh-agent-linux-${target_arch}"
  local base_url
  if [ "$VERSION" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  log "Downloading ${base_url}/${asset_name}..."
  download_file "${base_url}/${asset_name}" "$out_bin"

  if [ "$SKIP_CHECKSUM" -eq 0 ]; then
    local sums_file="$TMP_DIR/SHA256SUMS"
    log "Verifying SHA-256 checksum from ${base_url}/SHA256SUMS..."
    download_file "${base_url}/SHA256SUMS" "$sums_file"

    local expected actual
    expected="$(awk -v f="$asset_name" '$2 == f || $2 == "*"f {print tolower($1)}' "$sums_file" | head -n 1)"
    if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
      die "Missing or invalid SHA-256 entry for ${asset_name} in SHA256SUMS."
    fi
    actual="$(compute_sha256 "$out_bin")"
    if [ "$actual" != "$expected" ]; then
      die "SHA-256 mismatch for ${asset_name}: expected ${expected}, got ${actual}."
    fi
    log "SHA-256 verified (${actual})."
  else
    warn "Skipping SHA-256 checksum verification (--skip-checksum)."
  fi

  chmod 0755 "$out_bin"
}

write_agent_env() {
  local token="$1"
  local agent_id="${2:-}"
  local allowed_csv="${3:-}"
  $SUDO install -d -m 0700 -o root -g root "$ENV_DIR"
  $SUDO install -m 0600 -o root -g root /dev/null "${ENV_FILE}.tmp.$$"
  if [ -n "$agent_id" ]; then
    if [ -n "$allowed_csv" ]; then
      printf 'SSH_AGENT_ID=%s\nSSH_AGENT_IDP_URL=%s\nSSH_AGENT_TOKEN=%s\nSSH_AGENT_ALLOWED_USERS=%s\n' "$agent_id" "$IDP_URL" "$token" "$allowed_csv" | $SUDO tee "${ENV_FILE}.tmp.$$" >/dev/null
    else
      printf 'SSH_AGENT_ID=%s\nSSH_AGENT_IDP_URL=%s\nSSH_AGENT_TOKEN=%s\n' "$agent_id" "$IDP_URL" "$token" | $SUDO tee "${ENV_FILE}.tmp.$$" >/dev/null
    fi
  else
    printf 'SSH_AGENT_IDP_URL=%s\nSSH_AGENT_TOKEN=%s\n' "$IDP_URL" "$token" | $SUDO tee "${ENV_FILE}.tmp.$$" >/dev/null
  fi
  $SUDO chmod 0600 "${ENV_FILE}.tmp.$$"
  $SUDO chown root:root "${ENV_FILE}.tmp.$$"
  $SUDO mv -f "${ENV_FILE}.tmp.$$" "$ENV_FILE"
  log "Wrote ${ENV_FILE} (mode 0600, root:root)."
}

write_systemd_unit() {
  local unit_tmp="$TMP_DIR/${SERVICE_NAME}.service"
  local daemon_allowed_users="$ALLOWED_USERS"
  if [ -n "$AGENT_ID" ] && [ "$EXPLICIT_ALLOWED_USERS" -eq 0 ]; then
    daemon_allowed_users="*"
  fi
  local allowed_line="  -allowed-users \"${daemon_allowed_users}\""
  if [ -n "$HOST_KEYS" ] || [ "$NO_SSH_CA" -eq 0 ]; then
    allowed_line="${allowed_line} \\"
  fi
  {
    cat <<EOF
[Unit]
Description=Beyond-Home Zero-Trust SSH URL Gateway (${ROUTER_NAME})
After=network-online.target ssh.service sshd.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH} \\
  -listen ${LISTEN_ADDR} \\
  -upstream ${UPSTREAM_ADDR} \\
  -idp-url ${IDP_URL} \\
  -router-name ${ROUTER_NAME} \\
${allowed_line}
EOF
    if [ -n "$HOST_KEYS" ]; then
      if [ "$NO_SSH_CA" -eq 0 ]; then
        printf '  -host-keys %s \\\n' "$HOST_KEYS"
      else
        printf '  -host-keys %s\n' "$HOST_KEYS"
      fi
    fi
    if [ "$NO_SSH_CA" -eq 0 ]; then
      printf '  -ca-pubkey-file %s \\\n' "$SSH_CA_PUBKEY_DEST"
      printf '  -principals-dir %s\n' "$SSH_CA_PRINCIPALS_DIR"
    fi
    cat <<'EOF'
KillMode=process
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=
LimitNOFILE=4096
EOF
    if ! (command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet 2>/dev/null); then
      cat <<'EOF'
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
EOF
    fi
    cat <<'EOF'

[Install]
WantedBy=multi-user.target
EOF
  } > "$unit_tmp"

  $SUDO install -m 0644 -o root -g root "$unit_tmp" "$UNIT_PATH"
  log "Installed systemd unit ${UNIT_PATH}."
}

parse_probe_endpoint() {
  local addr="$1"
  local host="" port=""
  if [[ "$addr" =~ ^:([0-9]+)$ ]]; then
    host="127.0.0.1"
    port="${BASH_REMATCH[1]}"
  elif [[ "$addr" =~ ^0\.0\.0\.0:([0-9]+)$ ]]; then
    host="127.0.0.1"
    port="${BASH_REMATCH[1]}"
  elif [[ "$addr" =~ ^\[::\]:([0-9]+)$ ]]; then
    host="127.0.0.1"
    port="${BASH_REMATCH[1]}"
  elif [[ "$addr" =~ ^\[([^]]+)\]:([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  elif [[ "$addr" =~ ^([^:]+):([0-9]+)$ ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  else
    die "Unable to parse host:port from --listen '${addr}'."
  fi
  printf '%s %s' "$host" "$port"
}

verify_service() {
  $SUDO systemctl is-active --quiet "${SERVICE_NAME}.service" || die "${SERVICE_NAME}.service is not active."

  local endpoint probe_host probe_port
  endpoint="$(parse_probe_endpoint "$LISTEN_ADDR")"
  read -r probe_host probe_port <<< "$endpoint"
  if ! [[ "$probe_host" =~ ^[a-zA-Z0-9.:-]+$ ]] || ! [[ "$probe_port" =~ ^[0-9]{1,5}$ ]] || [ "$((10#$probe_port))" -lt 1 ] || [ "$((10#$probe_port))" -gt 65535 ]; then
    die "Invalid probe endpoint '${probe_host}:${probe_port}'."
  fi

  local banner="" attempt=1
  while [ "$attempt" -le 10 ]; do
    banner="$(timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2" && IFS= read -r -t 3 line <&3 && printf "%s" "${line//$'\''\r'\''/}"' _ "$probe_host" "$probe_port" 2>/dev/null || true)"
    if [[ "$banner" == SSH-2.0-* ]]; then
      log "Verified ${SERVICE_NAME}.service is active and serving '${banner}' on ${probe_host}:${probe_port}."
      return 0
    fi
    sleep 0.3
    attempt=$((attempt + 1))
  done

  die "Service ${SERVICE_NAME}.service is active, but did not return an SSH-2.0- banner on ${probe_host}:${probe_port} (last='${banner:-<empty>}')."
}

record_authorized_keys_pre
RESOLVED_ARCH="$(detect_arch)"
IDP_URL="$(resolve_idp_url)"
DETECTED_LOCAL_USERS="$(detect_local_login_users)"
SAVED_ENV_USERS="$(read_env_var "SSH_AGENT_ALLOWED_USERS")"
if [ "$EXPLICIT_ALLOWED_USERS" -eq 0 ]; then
  if [ -n "$SAVED_ENV_USERS" ]; then
    ALLOWED_USERS="$(merge_csv_users "$SAVED_ENV_USERS" "$DETECTED_LOCAL_USERS")"
  else
    ALLOWED_USERS="$DETECTED_LOCAL_USERS"
  fi
fi
acquire_binary "$RESOLVED_ARCH"

AGENT_ID=""
RESOLVED_TOKEN=""
if [ "$FORCE_LINK" -eq 0 ]; then
  RESOLVED_TOKEN="$(resolve_existing_or_explicit_token)"
fi

if [ "$FORCE_LINK" -eq 0 ] && [ -n "$RESOLVED_TOKEN" ]; then
  if [ "$HAS_NON_INTERACTIVE_TOKEN" -eq 0 ]; then
    AGENT_ID="$(read_env_var "SSH_AGENT_ID")"
  fi
  if [ -z "$AGENT_ID" ]; then
    warn "Using legacy global shared-token mode. Per-host interactive agent linking (--link) is strongly recommended."
  fi
  write_agent_env "$RESOLVED_TOKEN" "$AGENT_ID" "$ALLOWED_USERS"
else
  log "Starting interactive browser linking against ${IDP_URL}..."
  $SUDO "$TMP_DIR/beyond-home-ssh-agent" -link \
    -idp-url "$IDP_URL" \
    -router-name "$ROUTER_NAME" \
    -allowed-users "$ALLOWED_USERS" \
    -write-env "$ENV_FILE"
  AGENT_ID="$(read_env_var "SSH_AGENT_ID")"
  [ -n "$AGENT_ID" ] || die "Interactive linking did not record SSH_AGENT_ID in ${ENV_FILE}."
  LINKED_USERS="$(read_env_var "SSH_AGENT_ALLOWED_USERS")"
  if [ -n "$LINKED_USERS" ] && [ "$EXPLICIT_ALLOWED_USERS" -eq 0 ]; then
    ALLOWED_USERS="$LINKED_USERS"
  fi
fi

$SUDO install -d -m 0755 -o root -g root "$(dirname "$BIN_PATH")"
$SUDO install -m 0755 -o root -g root "$TMP_DIR/beyond-home-ssh-agent" "${BIN_PATH}.tmp.$$"
$SUDO mv -f "${BIN_PATH}.tmp.$$" "$BIN_PATH"
log "Installed binary to ${BIN_PATH} (linux/${RESOLVED_ARCH})."

if [ "$NO_SSH_CA" -eq 0 ]; then
  setup_ssh_ca
else
  log "Skipping OpenSSH sshd User CA configuration (--no-ssh-ca)."
fi

write_systemd_unit

$SUDO systemctl daemon-reload
$SUDO systemctl enable "${SERVICE_NAME}.service" >/dev/null
$SUDO systemctl restart "${SERVICE_NAME}.service"

if [ "$VERIFY" -eq 1 ]; then
  verify_service
fi

assert_authorized_keys_unchanged
log "Installation complete."
log "  Status:    systemctl status ${SERVICE_NAME}"
log "  Logs:      journalctl -u ${SERVICE_NAME} -f"
log "  Uninstall: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh | sudo bash -s -- --uninstall"
