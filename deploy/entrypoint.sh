#!/bin/sh
# Container entrypoint (A14). The host's secrets are mounted READ-ONLY at a staging path. Their
# mode bits there depend on the host (Docker Desktop on Windows/macOS shows bind-mounted files as
# 0777, and the owner may be another uid), so the vault would rightly refuse them. Copy the
# master key, as the unprivileged app user and with umask 077, into a tmpfs that only this user
# can read: mode 0600, never written to a disk layer of the container.
set -eu
umask 077
src="${PHARMATRUST_HOST_SECRETS_DIR:-/run/pharmatrust-host-secrets}"
dst="${PHARMATRUST_SECRETS_DIR:-/run/pharmatrust-secrets}"
if [ ! -r "$src/master.key" ]; then
  echo "entrypoint: $src/master.key missing: run scripts/vault_init.py on the host" >&2
  exit 1
fi
rm -f "$dst/master.key"
cp "$src/master.key" "$dst/master.key"
chmod 600 "$dst/master.key"
export PHARMATRUST_VAULT_MASTER_KEY_FILE="$dst/master.key"
# --proxy-headers: uvicorn takes the client address from X-Forwarded-For, but only when the
# connection comes from PHARMATRUST_TRUSTED_PROXIES (the app applies the same rule itself, A1).
exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 \
  --proxy-headers --forwarded-allow-ips "${PHARMATRUST_TRUSTED_PROXIES:-127.0.0.1}"
