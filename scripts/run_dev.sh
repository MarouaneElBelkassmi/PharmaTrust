#!/bin/sh
# Local development server (after: python scripts/seed_demo.py). Same as, on every OS:
#   python scripts/run_dev.py
set -e
exec python "$(dirname "$0")/run_dev.py" "$@"
