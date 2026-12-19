"""Split the vault master key among custodians (Shamir secret sharing, default 3 of 5).

    python scripts/split_master_key.py --key secrets/master.key --out shares/ [--threshold 3]

Writes share-1.txt ... share-N.txt, each readable by its owner only. Procedure:
1. Run this on the offline machine that holds the key; give ONE share file to each custodian
   (e.g. on a separate USB key in a sealed envelope), then delete the share files from the disk.
2. Any THRESHOLD custodians can rebuild the key with scripts/restore_master_key.py; fewer learn
   nothing about it.
3. Re-split after a master key rotation (scripts/rotate_master_key.py) or a custodian leaving:
   old shares rebuild the OLD key only.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.portable import write_private_file  # noqa: E402
from app.vault.escrow import split_key  # noqa: E402
from app.vault.service import read_master_key_file  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", default="secrets/master.key", type=Path)
    parser.add_argument("--out", default="shares", type=Path)
    parser.add_argument("--threshold", default=3, type=int)
    parser.add_argument("--count", default=5, type=int)
    args = parser.parse_args()
    key_id, key = read_master_key_file(args.key)  # refuses a key readable by others
    shares = split_key(key, threshold=args.threshold, count=args.count, key_id=key_id)
    for number, line in enumerate(shares, start=1):
        write_private_file(args.out / f"share-{number}.txt", (line + "\n").encode())
    print(
        f"Wrote {len(shares)} shares to {args.out} ({args.threshold} needed). Give one to each "
        "custodian, then delete them from this disk."
    )


if __name__ == "__main__":
    main()
