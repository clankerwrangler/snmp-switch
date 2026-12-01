#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
CLI="$SCRIPT_DIR/scripts/switchlab_cli.py"

if command -v python3 >/dev/null 2>&1; then
    exec python3 "$CLI" "$@"
elif command -v python >/dev/null 2>&1; then
    exec python "$CLI" "$@"
else
    echo "Error: Python 3 is required to run switchlab.sh." >&2
    exit 1
fi
