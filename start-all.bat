@echo off
rem SealedPost: double-click to start the server (if it isn't running yet) and open the app.
title SealedPost
cd /d "%~dp0"
call scripts\ensure_env.bat
if errorlevel 1 goto :fail

".venv\Scripts\python.exe" scripts\server_up.py
if not errorlevel 1 goto :app

echo [SealedPost] Starting the server in its own window...
start "SealedPost Server" "%~dp0start-server.bat"

set /a tries=0
:wait
".venv\Scripts\python.exe" scripts\server_up.py
if not errorlevel 1 goto :app
set /a tries+=1
if %tries% geq 30 (
    echo [SealedPost] The server did not start. Look at the server window for the error.
    goto :fail
)
ping -n 2 127.0.0.1 >nul
goto :wait

:app
echo [SealedPost] Opening the app...
start "" ".venv\Scripts\pythonw.exe" -m frontend
exit /b 0

:fail
pause
exit /b 1
