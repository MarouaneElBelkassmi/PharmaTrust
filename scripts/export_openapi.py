"""Export the OpenAPI contract to docs/openapi.json.

The export includes the LAB_MODE routes so the contract documents them; they are tagged "lab"
and are absent from the production configuration. A test fails if this file is out of date.

Usage: python scripts/export_openapi.py
"""

import json
import sys
from pathlib import Path

# Runnable as a file from any directory: app imports evaluation, which is not an installed package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

OUTPUT = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"


def main() -> None:
    spec = create_app(
        Settings(lab_mode=True, allow_ephemeral_keys=True, enable_rate_limit=False)
    ).openapi()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"Wrote {OUTPUT} ({len(spec['paths'])} paths)")


if __name__ == "__main__":
    main()
