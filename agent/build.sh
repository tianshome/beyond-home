#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
if [ -d /usr/local/go/bin ]; then
  export PATH="/usr/local/go/bin:$PATH"
fi

VERSION="${VERSION:-dev}"
DIST_DIR="${DIST_DIR:-./dist}"
ASSETS_OUT_ROOT="${ASSETS_OUT_ROOT:-}"

if ! [[ "$VERSION" =~ ^[0-9A-Za-z._+-]{1,64}$ ]]; then
  echo "Invalid VERSION '${VERSION}' (expected ^[0-9A-Za-z._+-]{1,64}$)" >&2
  exit 1
fi

LDFLAGS="-s -w -X main.version=${VERSION}"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

build_target() {
  local goarch="$1"
  local out_name="$2"
  shift 2
  env CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" "$@" \
    go build -trimpath -ldflags="$LDFLAGS" -o "$DIST_DIR/$out_name" ./cmd/beyond-home-ssh-agent
}

build_target amd64 "beyond-home-ssh-agent-linux-amd64"
build_target arm64 "beyond-home-ssh-agent-linux-arm64"
build_target arm "beyond-home-ssh-agent-linux-armv7" GOARM=7
build_target riscv64 "beyond-home-ssh-agent-linux-riscv64"

(
  cd "$DIST_DIR"
  sha256sum beyond-home-ssh-agent-linux-* > SHA256SUMS
)

if [ -n "$ASSETS_OUT_ROOT" ]; then
  for plat in debian-12-amd64 debian-13-amd64 ubuntu-20.04-amd64 ubuntu-22.04-amd64 ubuntu-24.04-amd64 ubuntu-26.04-amd64; do
    mkdir -p "$ASSETS_OUT_ROOT/$plat"
    install -m 0755 "$DIST_DIR/beyond-home-ssh-agent-linux-amd64" "$ASSETS_OUT_ROOT/$plat/beyond-home-ssh-agent"
  done
  mkdir -p "$ASSETS_OUT_ROOT/ubuntu-20.04-arm64"
  install -m 0755 "$DIST_DIR/beyond-home-ssh-agent-linux-arm64" "$ASSETS_OUT_ROOT/ubuntu-20.04-arm64/beyond-home-ssh-agent"
  echo "Updated local Ansible assets under $ASSETS_OUT_ROOT"
fi

ls -lh "$DIST_DIR"
cat "$DIST_DIR/SHA256SUMS"
