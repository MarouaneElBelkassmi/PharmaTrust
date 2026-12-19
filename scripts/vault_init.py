"""Create the vault master key file (mode 0600, refuses to overwrite).

    python scripts/vault_init.py [--out secrets/master.key]

Then set PHARMATRUST_VAULT_MASTER_KEY_FILE to that path. The file is git-ignored. Without it
every encrypted template is lost: split it among custodians with scripts/split_master_key.py
(3 of 5 by default) and rebuild it with scripts/restore_master_key.py.
"""

import argparse
from pathlib import Path

from app.vault.service import generate_master_key_file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="secrets/master.key", type=Path)
    out = parser.parse_args().out
    generate_master_key_file(out)
    print(f"Master key written to {out}. Set PHARMATRUST_VAULT_MASTER_KEY_FILE={out}")


if __name__ == "__main__":
    main()
