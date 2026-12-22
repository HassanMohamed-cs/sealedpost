#!/bin/bash
# SealedPost: double-click to start the server (if it isn't running yet) and open the app.
cd "$(dirname "$0")" || exit 1

fail() { read -r -p "Press Enter to close..."; exit 1; }

bash scripts/ensure_env.sh || fail

if ! .venv/bin/python scripts/server_up.py; then
    echo "[SealedPost] Starting the server in its own window..."
    chmod +x start-server.command start-ca.command
    open -a Terminal "$PWD/start-server.command"
    for _ in $(seq 30); do
        .venv/bin/python scripts/server_up.py && break
        sleep 1
    done
    if ! .venv/bin/python scripts/server_up.py; then
        echo "[SealedPost] The server did not start. Look at the server window for the error."
        fail
    fi
fi

echo "[SealedPost] Opening the app..."
nohup .venv/bin/python -m frontend >/dev/null 2>&1 &
echo "[SealedPost] The app is open. You can close this window."
