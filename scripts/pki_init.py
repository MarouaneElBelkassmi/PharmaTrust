"""Create the internal CA hierarchy: offline root, online intermediate.

    python scripts/pki_init.py [--out pki/out]

The root key is written to <out>/offline/root.key: copy it to offline storage and delete it from
the server. Point PHARMATRUST_PKI_DIR at <out>/online. Generated files are git-ignored.
"""

import argparse
from pathlib import Path

from app.pki.ca import write_hierarchy


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="pki/out", type=Path)
    paths = write_hierarchy(parser.parse_args().out)
    print(f"Root key (KEEP OFFLINE): {paths.root_key}")
    print(f"Online CA directory:     {paths.online_dir}")
    print(f"Set PHARMATRUST_PKI_DIR={paths.online_dir}")


if __name__ == "__main__":
    main()
