#!/bin/sh
# /usr/local/sbin/authorized-keys-chain.sh
#
# Chains OpenPubkey SSH (opkssh) verification with FreeIPA/SSSD
# (/usr/bin/sss_ssh_authorizedkeys) — or optionally a cached HTTPS FIDO2 key
# fetcher — on root-controlled servers that participate in FreeIPA.
#
# Install:
#   sudo install -o root -g opksshuser -m 0750 authorized-keys-chain.sh \
#     /usr/local/sbin/authorized-keys-chain.sh
#
# sshd_config:
#   AuthorizedKeysCommand /usr/local/sbin/authorized-keys-chain.sh %u %k %t
#   AuthorizedKeysCommandUser opksshuser
#
# Security & OpenSSH rules:
# - sshd refuses to run AuthorizedKeysCommand if the binary or ANY parent
#   directory is group/world-writable or not owned by root.
# - opkssh requires %u (username), %k (base64 key/cert), %t (key type).
# - Failures in one source MUST NOT prevent the other source from printing
#   valid authorized keys (hence `|| true` + short `timeout`).
# - Stderr goes to journald (sshd discards stderr or logs at VERBOSE); never
#   echo debug secrets or tokens to stdout (stdout must contain ONLY valid
#   OpenSSH authorized_keys lines!).

set -eu

USER_NAME="${1:-}"
KEY_BLOB="${2:-}"
KEY_TYPE="${3:-}"

# Reject empty or suspicious usernames defensively.
case "${USER_NAME}" in
  ""|*[!a-zA-Z0-9._-]*)
    exit 0
    ;;
esac

# 1) OpenPubkey (opkssh) — only invoke when the client offered a certificate
#    (avoids unnecessary network/process overhead for regular static keys).
case "${KEY_TYPE}" in
  *-cert-v01@openssh.com)
    if [ -x /usr/local/bin/opkssh ] && [ -n "${KEY_BLOB}" ]; then
      timeout 10 /usr/local/bin/opkssh verify "${USER_NAME}" "${KEY_BLOB}" "${KEY_TYPE}" || true
    fi
    ;;
esac

# 2) FreeIPA / SSSD directory keys (if host is domain-joined).
if [ -x /usr/bin/sss_ssh_authorizedkeys ]; then
  timeout 5 /usr/bin/sss_ssh_authorizedkeys "${USER_NAME}" || true
fi

# 3) Optional alternative (Pattern 3): HTTPS FIDO2 `ed25519-sk` key cache.
#    Replace or supplement step 1 with a cron-synced local cache file
#    (/var/cache/j7n-authkeys/<user>) so logins succeed even if auth.example.org
#    or WAN transit is unreachable.
# CACHE_FILE="/var/cache/j7n-authkeys/${USER_NAME}"
# if [ -f "${CACHE_FILE}" ]; then
#   cat "${CACHE_FILE}"
# fi

exit 0
