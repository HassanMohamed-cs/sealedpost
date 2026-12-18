#!/bin/bash
# SealedPost: double-click to start the server on this Mac.
cd "$(dirname "$0")" || exit 1

fail() { read -r -p "Press Enter to close..."; exit 1; }

bash scripts/ensure_env.sh || fail
if .venv/bin/python scripts/server_up.py; then
    echo "[SealedPost] A server is already running on this computer (port 8000)."
    fail
fi

.venv/bin/python -m backend "$@"
echo
echo "[SealedPost] The server has stopped."
read -r -p "Press Enter to close..."
