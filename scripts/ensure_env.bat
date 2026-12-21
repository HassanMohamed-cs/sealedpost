@echo off
rem Makes sure .venv exists and has every package SealedPost needs.
rem Called by the start-*.bat launchers from the project folder.

if not exist ".venv\Scripts\python.exe" (
    echo [SealedPost] First run: creating the Python environment...
    where py >nul 2>nul && py -3 -m venv .venv
    if not exist ".venv\Scripts\python.exe" python -m venv .venv
    if not exist ".venv\Scripts\python.exe" (
        echo [SealedPost] Could not find Python. Install Python 3.11 or newer from https://www.python.org and try again.
        exit /b 1
    )
)

".venv\Scripts\python.exe" -c "import fastapi, uvicorn, websockets, PySide6, requests, asn1crypto" >nul 2>nul
if errorlevel 1 (
    echo [SealedPost] Installing the required packages. This takes a minute the first time...
    ".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
    if errorlevel 1 (
        echo [SealedPost] Installing the packages failed. Check your internet connection and try again.
        exit /b 1
    )
)
exit /b 0
