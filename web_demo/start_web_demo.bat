@echo off
title Web Demo - START
cd /d "%~dp0"
echo ==============================================
echo  Web Attack Demo - starting 3 separate systems
echo ==============================================
echo  1) Demo website       http://localhost:8081
echo  2) Attacker console   http://localhost:8082
echo  3) Honeypot dashboard http://localhost:8083
echo.
if exist web_events.jsonl del /q web_events.jsonl
start "WEBDEMO-1-site" python demo_site.py
start "WEBDEMO-2-attacker" python attacker_console.py
start "WEBDEMO-3-dashboard" python web_dashboard.py
timeout /t 3 /nobreak >nul
start "" http://localhost:8081
start "" http://localhost:8082
start "" http://localhost:8083
echo Three browser tabs opened. Old data was removed (fresh start).
echo To stop everything: run stop_web_demo.bat
pause
