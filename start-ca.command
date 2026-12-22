#!/bin/bash
# SealedPost: double-click to start the Certificate Authority on this Mac.
# It is a separate program from the chat server (start-server starts both).
cd "$(dirname "$0")" || exit 1

fail() { read -r -p "Press Enter to close..."; exit 1; }

bash scripts/ensure_env.sh || fail
if .venv/bin/python scripts/server_up.py 8001; then
    echo "[SealedPost] The Certificate Authority is already running on this computer (port 8001)."
    fail
fi

.venv/bin/python -m ca "$@"
echo
echo "[SealedPost] The Certificate Authority has stopped."
read -r -p "Press Enter to close..."
