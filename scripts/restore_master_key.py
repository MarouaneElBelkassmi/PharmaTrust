"""Rebuild the vault master key from custodians' shares (see scripts/split_master_key.py).

    python scripts/restore_master_key.py --out secrets/master.key share-1.txt share-3.txt s5.txt

Needs THRESHOLD different shares of the same key. The rebuilt key is checked against the key
check value carried by the shares, written owner-only, and never over an existing file.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.portable import write_private_file  # noqa: E402
from app.vault.escrow import EscrowError, combine_shares, parse_share  # noqa: E402
from app.vault.service import format_master_key  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="secrets/master.key", type=Path)
    parser.add_argument("shares", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        lines = [p.read_text(encoding="utf-8") for p in args.shares]
        key = combine_shares(lines)
    except EscrowError as exc:
        raise SystemExit(f"restore refused: {exc}") from exc
    write_private_file(args.out, format_master_key(parse_share(lines[0]).key_id, key))
    print(f"Master key restored to {args.out}. Set PHARMATRUST_VAULT_MASTER_KEY_FILE={args.out}")


if __name__ == "__main__":
    main()
