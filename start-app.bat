@echo off
rem SealedPost: double-click to open the chat app.
rem The server must be running, on this computer or on another one on the network.
cd /d "%~dp0"
call scripts\ensure_env.bat
if errorlevel 1 (
    pause
    exit /b 1
)
start "" ".venv\Scripts\pythonw.exe" -m frontend
