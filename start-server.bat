@echo off
rem SealedPost: double-click to start the server on this computer.
rem The Certificate Authority is a separate program: it opens in its own window.
title SealedPost Server
cd /d "%~dp0"
call scripts\ensure_env.bat
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" scripts\server_up.py
if not errorlevel 1 (
    echo [SealedPost] A server is already running on this computer ^(port 8000^).
    goto :fail
)

".venv\Scripts\python.exe" scripts\server_up.py 8001
if errorlevel 1 (
    echo [SealedPost] Starting the Certificate Authority in its own window...
    start "SealedPost Certificate Authority" "%~dp0start-ca.bat"
)

netsh advfirewall firewall show rule name="SealedPost CA (TCP 8001)" >nul 2>&1
if errorlevel 1 (
    echo [SealedPost] If other devices can't connect, double-click allow-network.bat once.
)

".venv\Scripts\python.exe" -m backend %*
echo.
echo [SealedPost] The server has stopped.
:fail
pause
