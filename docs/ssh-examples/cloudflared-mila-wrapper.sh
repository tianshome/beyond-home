#!/bin/sh
# ~/.local/bin/cloudflared-mila-wrapper.sh
#
# Wrapper for ProxyCommand so Access Service Token credentials are loaded from
# a mode-0600 env file into environment variables rather than passed on argv
# (where they would be visible in `ps aux` and `~/.ssh/config`).
#
# Setup:
#   mkdir -p ~/.config/j7n-ssh && chmod 700 ~/.config/j7n-ssh
#   cat <<'EOF' > ~/.config/j7n-ssh/service-token.env
#   TUNNEL_SERVICE_TOKEN_ID=<YOUR_CF_ACCESS_CLIENT_ID>
#   TUNNEL_SERVICE_TOKEN_SECRET=<YOUR_CF_ACCESS_CLIENT_SECRET>
#   EOF
#   chmod 600 ~/.config/j7n-ssh/service-token.env
#   install -m 0700 cloudflared-mila-wrapper.sh ~/.local/bin/cloudflared-mila-wrapper.sh

set -eu

HOSTNAME="${1:?usage: cloudflared-mila-wrapper.sh <hostname>}"
ENV_FILE="${HOME}/.config/j7n-ssh/service-token.env"

if [ ! -f "${ENV_FILE}" ]; then
  echo "Missing ${ENV_FILE}" >&2
  exit 1
fi

# shellcheck disable=SC1090
set -a
. "${ENV_FILE}"
set +a

# cloudflared 2023.4.1+ natively reads TUNNEL_SERVICE_TOKEN_ID and
# TUNNEL_SERVICE_TOKEN_SECRET from the process environment (no argv exposure!).
exec /usr/local/bin/cloudflared access ssh --hostname "${HOSTNAME}"
