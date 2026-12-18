@echo off
rem SealedPost: double-click to start the server on this computer.
title SealedPost Server
cd /d "%~dp0"
call scripts\ensure_env.bat
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" scripts\server_up.py
if not errorlevel 1 (
    echo [SealedPost] A server is already running on this computer ^(port 8000^).
    goto :fail
)

".venv\Scripts\python.exe" -m backend %*
echo.
echo [SealedPost] The server has stopped.
:fail
pause
