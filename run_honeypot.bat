@echo off
title Honeypot Controller
echo Starting Multi-Service Honeypot System...
echo.

:: Start the Honeypot Server in a new window
start "Honeypot Server" cmd /k "python server.py"

:: Give the server a moment to initialize
timeout /t 2 >nul

:: Start the Dashboard in a new window
start "Honeypot Dashboard" cmd /k "python dashboard.py"

echo.
echo All services are starting up!
echo --------------------------------------------------
echo Monitoring Dashboard: http://127.0.0.1:5000
echo --------------------------------------------------
echo.
pause
