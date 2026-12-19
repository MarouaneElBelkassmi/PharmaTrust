#!/bin/sh
# Container entrypoint (A14). The host's secrets are mounted READ-ONLY at a staging path. Their
# mode bits and owner depend on the host, so the app user may not be able to read a private key.
# Run this short staging step as root, copy the key into the app-owned tmpfs with mode 0600, then
# drop to the unprivileged app user before starting the service. The key is never written to an
# image layer.
set -eu
umask 077
src="${PHARMATRUST_HOST_SECRETS_DIR:-/run/pharmatrust-host-secrets}"
dst="${PHARMATRUST_SECRETS_DIR:-/run/pharmatrust-secrets}"
if [ ! -r "$src/master.key" ]; then
  echo "entrypoint: $src/master.key missing: run scripts/vault_init.py on the host" >&2
  exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
  install -o app -g app -m 600 "$src/master.key" "$dst/master.key"
else
  install -m 600 "$src/master.key" "$dst/master.key"
fi
export PHARMATRUST_VAULT_MASTER_KEY_FILE="$dst/master.key"
# --proxy-headers: uvicorn takes the client address from X-Forwarded-For, but only when the
# connection comes from PHARMATRUST_TRUSTED_PROXIES (the app applies the same rule itself, A1).
set -- app.main:create_app --factory --host 0.0.0.0 --port 8000 \
  --proxy-headers --forwarded-allow-ips "${PHARMATRUST_TRUSTED_PROXIES:-127.0.0.1}"
if [ "$(id -u)" -eq 0 ]; then
  exec python -c '
import os
import pwd
import sys

app = pwd.getpwnam("app")
os.setgroups([])
os.setgid(app.pw_gid)
os.setuid(app.pw_uid)
os.environ["HOME"] = app.pw_dir
os.environ["USER"] = app.pw_name
os.environ["LOGNAME"] = app.pw_name
os.execvp("uvicorn", ["uvicorn", *sys.argv[1:]])
' "$@"
fi
exec uvicorn "$@"
