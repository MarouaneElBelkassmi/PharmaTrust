#!/bin/sh
# Local development server with persistent files under ./data (after: python scripts/seed_demo.py).
set -e
export PHARMATRUST_PKI_DIR="${PHARMATRUST_PKI_DIR:-pki/out/online}"
export PHARMATRUST_VAULT_MASTER_KEY_FILE="${PHARMATRUST_VAULT_MASTER_KEY_FILE:-secrets/master.key}"
for m in IDENTITY TEMPLATE AUDIT MES PKI VAULT; do
  eval "export PHARMATRUST_${m}_DB_URL=\${PHARMATRUST_${m}_DB_URL:-sqlite:///data/$(echo $m | tr A-Z a-z).db}"
done
exec uvicorn app.main:create_app --factory --reload
