#!/bin/sh
# Linux/macOS wrapper; on Windows run: python scripts\smoke_compose.py
exec python3 "$(dirname "$0")/smoke_compose.py" "$@"
