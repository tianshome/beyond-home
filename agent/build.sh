#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
if [ -d /usr/local/go/bin ]; then
  export PATH="/usr/local/go/bin:$PATH"
fi

VERSION="${VERSION:-dev}"
DIST_DIR="${DIST_DIR:-./dist}"
SKIP_LOCAL_ASSETS="${SKIP_LOCAL_ASSETS:-0}"
ASSETS_OUT_ROOT="${ASSETS_OUT_ROOT:-}"

LDFLAGS="-s -w -X main.version=${VERSION}"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

build_target() {
  local goarch="$1"
  local out_name="$2"
  shift 2
  env CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" "$@" \
    go build -trimpath -ldflags="$LDFLAGS" -o "$DIST_DIR/$out_name" ./cmd/j7n-ssh-agent
}

build_target amd64 "j7n-ssh-agent-linux-amd64"
build_target arm64 "j7n-ssh-agent-linux-arm64"
build_target arm "j7n-ssh-agent-linux-armv7" GOARM=7
build_target riscv64 "j7n-ssh-agent-linux-riscv64"

(
  cd "$DIST_DIR"
  sha256sum j7n-ssh-agent-linux-* > SHA256SUMS
)

if [ "$SKIP_LOCAL_ASSETS" != "1" ]; then
  if [ -n "$ASSETS_OUT_ROOT" ]; then
    LOCAL_ASSETS="$ASSETS_OUT_ROOT"
  else
    PARENT_DIR="$(cd ../.. 2>/dev/null && pwd || true)"
    LOCAL_ASSETS="${PARENT_DIR:+$PARENT_DIR/bird-configs/assets/binaries}"
  fi

  if [ -n "$LOCAL_ASSETS" ] && [ -d "$(dirname "$(dirname "$LOCAL_ASSETS")")" ]; then
    for plat in debian-12-amd64 debian-13-amd64 ubuntu-20.04-amd64 ubuntu-22.04-amd64 ubuntu-24.04-amd64 ubuntu-26.04-amd64; do
      mkdir -p "$LOCAL_ASSETS/$plat"
      install -m 0755 "$DIST_DIR/j7n-ssh-agent-linux-amd64" "$LOCAL_ASSETS/$plat/j7n-ssh-agent"
    done
    mkdir -p "$LOCAL_ASSETS/ubuntu-20.04-arm64"
    install -m 0755 "$DIST_DIR/j7n-ssh-agent-linux-arm64" "$LOCAL_ASSETS/ubuntu-20.04-arm64/j7n-ssh-agent"
    echo "Updated local Ansible assets under $LOCAL_ASSETS"
  fi
fi

ls -lh "$DIST_DIR"
cat "$DIST_DIR/SHA256SUMS"
