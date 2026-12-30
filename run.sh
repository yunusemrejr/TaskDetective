#!/usr/bin/env bash
# TaskDetective — Build-if-needed and launch script
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$DIR/task-detective"

# Rebuild automatically whenever the binary is missing or any source/header changed
if [[ ! -x "$BIN" ]] || ! make --no-print-directory -C "$DIR" -q task-detective >/dev/null 2>&1; then
    echo "[TaskDetective] Building native binary..." >&2
    make --no-print-directory -C "$DIR" -j"$(nproc 2>/dev/null || echo 2)"
fi

exec "$BIN" "$@"
