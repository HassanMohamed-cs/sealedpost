#!/bin/bash
# Makes sure .venv exists and has every package SealedPost needs.
# Called by the start-*.command launchers from the project folder.

if [ ! -x .venv/bin/python ]; then
    echo "[SealedPost] First run: creating the Python environment..."
    if ! python3 -m venv .venv; then
        echo "[SealedPost] Could not find Python. Install Python 3.11 or newer from https://www.python.org and try again."
        exit 1
    fi
fi

if ! .venv/bin/python -c "import fastapi, uvicorn, websockets, PySide6, requests, asn1crypto" 2>/dev/null; then
    echo "[SealedPost] Installing the required packages. This takes a minute the first time..."
    if ! .venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt; then
        echo "[SealedPost] Installing the packages failed. Check your internet connection and try again."
        exit 1
    fi
fi
exit 0
