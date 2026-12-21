@echo off
rem SealedPost: run ONCE on the Windows computer that runs the server, so that
rem other devices can reach it (Windows Firewall blocks them by default).
rem Opens port 8000 for the chat server (TCP) and the Find button (UDP),
rem and port 8001 for the Certificate Authority (TCP).
rem Windows asks for administrator permission.

net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

netsh advfirewall firewall delete rule name="SealedPost server (TCP 8000)" >nul 2>&1
netsh advfirewall firewall delete rule name="SealedPost discovery (UDP 8000)" >nul 2>&1
netsh advfirewall firewall delete rule name="SealedPost CA (TCP 8001)" >nul 2>&1
netsh advfirewall firewall add rule name="SealedPost server (TCP 8000)" dir=in action=allow protocol=TCP localport=8000 profile=any
netsh advfirewall firewall add rule name="SealedPost discovery (UDP 8000)" dir=in action=allow protocol=UDP localport=8000 profile=any
netsh advfirewall firewall add rule name="SealedPost CA (TCP 8001)" dir=in action=allow protocol=TCP localport=8001 profile=any
echo.
echo [SealedPost] Done: other devices on your network can now reach the server and the CA.
echo [SealedPost] To undo, delete the three "SealedPost" rules in Windows Defender Firewall.
pause
