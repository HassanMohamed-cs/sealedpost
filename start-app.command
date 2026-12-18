#!/bin/bash
# SealedPost: double-click to open the chat app.
# The server must be running, on this computer or on another one on the network.
cd "$(dirname "$0")" || exit 1

bash scripts/ensure_env.sh || { read -r -p "Press Enter to close..."; exit 1; }
nohup .venv/bin/python -m frontend >/dev/null 2>&1 &
echo "[SealedPost] The app is open. You can close this window."
