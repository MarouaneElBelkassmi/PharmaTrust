"""Rotate the vault master key (A6): re-wrap every data key and signing key under a new key.

    python scripts/rotate_master_key.py --db sqlite:///data/vault.db \
        --old secrets/master.key --new secrets/master-2.key

1. Stop the service (the running process only holds the old key).
2. Run this: it creates the new key file (owner-only, id = next mk-N) and re-wraps everything in
   ONE database transaction. If it is interrupted nothing changes; run it again.
3. Point PHARMATRUST_VAULT_MASTER_KEY_FILE at the new file, restart, sign in once.
4. Re-split the new key among custodians (scripts/split_master_key.py). The rotation is recorded
   in the vault DB and copied into the audit log at the next start ("master_key_rotated").
5. Retire the old key: keep its shares sealed for as long as vault backups taken BEFORE the
   rotation are kept (they need it, docs/operations/sauvegarde_restauration.md), then destroy them.
"""

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.crypto.clock import Clock  # noqa: E402
from app.db import Database  # noqa: E402
from app.vault.service import (  # noqa: E402
    Vault,
    VaultError,
    generate_master_key_file,
    read_master_key_file,
)


def next_key_id(key_id: str) -> str:
    match = re.fullmatch(r"mk-(\d+)", key_id)
    return f"mk-{int(match.group(1)) + 1}" if match else f"{key_id}-next"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="vault database URL (PHARMATRUST_VAULT_DB_URL)")
    parser.add_argument("--old", required=True, type=Path)
    parser.add_argument("--new", required=True, type=Path)
    args = parser.parse_args()
    old_id, old_key = read_master_key_file(args.old)
    if args.new.exists():
        raise SystemExit(f"refused: {args.new} already exists (a key is never overwritten)")
    generate_master_key_file(args.new, key_id=next_key_id(old_id))
    new_id, new_key = read_master_key_file(args.new)
    vault = Vault(Database(args.db), Clock(), new_key, new_id, previous={old_id: old_key})
    try:
        counts = vault.rewrap_all()
    except VaultError as exc:  # e.g. the wrong old key: nothing changed, keep no unused key
        args.new.unlink()
        raise SystemExit(f"rotation refused, nothing changed: {exc}") from exc
    print(
        f"Rotated {old_id} -> {new_id}: {counts['data_keys']} data keys, "
        f"{counts['signing_keys']} signing keys. Set PHARMATRUST_VAULT_MASTER_KEY_FILE={args.new}"
    )


if __name__ == "__main__":
    main()
