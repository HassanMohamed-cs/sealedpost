#!/bin/bash
# SealedPost: double-click to start the server on this Mac.
# The Certificate Authority is a separate program: it opens in its own window.
cd "$(dirname "$0")" || exit 1

fail() { read -r -p "Press Enter to close..."; exit 1; }

bash scripts/ensure_env.sh || fail
if .venv/bin/python scripts/server_up.py; then
    echo "[SealedPost] A server is already running on this computer (port 8000)."
    fail
fi

if ! .venv/bin/python scripts/server_up.py 8001; then
    echo "[SealedPost] Starting the Certificate Authority in its own window..."
    chmod +x start-ca.command
    open -a Terminal "$PWD/start-ca.command"
fi

.venv/bin/python -m backend "$@"
echo
echo "[SealedPost] The server has stopped."
read -r -p "Press Enter to close..."
