@echo off
rem SealedPost: double-click to start the Certificate Authority on this computer.
rem It is a separate program from the chat server (start-server starts both).
title SealedPost Certificate Authority
cd /d "%~dp0"
call scripts\ensure_env.bat
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" scripts\server_up.py 8001
if not errorlevel 1 (
    echo [SealedPost] The Certificate Authority is already running on this computer ^(port 8001^).
    goto :fail
)

".venv\Scripts\python.exe" -m ca %*
echo.
echo [SealedPost] The Certificate Authority has stopped.
:fail
pause
