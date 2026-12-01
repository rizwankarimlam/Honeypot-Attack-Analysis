@echo off
title Cowrie Lab - START (fresh)
cd /d "%~dp0"
echo ==============================================
echo  Cowrie Honeypot Lab - starting (fresh data)
echo ==============================================
echo.
echo [1/4] Waiting for Docker Desktop engine...
:dockerwait
docker info >nul 2>&1
if %errorlevel% neq 0 (
  timeout /t 5 /nobreak >nul
  goto dockerwait
)
echo Docker is running.
echo.
echo [2/4] Starting containers...
docker compose up -d cowrie elasticsearch kibana logstash
echo.
echo [3/4] Waiting for Elasticsearch to be ready (usually 2-5 minutes). Please wait...
:wait
curl.exe -sf "http://127.0.0.1:9200/cowrie-*/_search?size=0" >nul 2>&1
if %errorlevel% neq 0 (
  timeout /t 5 /nobreak >nul
  goto wait
)
echo Elasticsearch is READY.
echo.
echo [4/4] Removing OLD attack data (the Kibana dashboard is kept)...
for /f %%i in ('curl.exe -s "http://127.0.0.1:9200/_cat/indices/cowrie-*?h=index"') do (
  curl.exe -s -X DELETE "http://127.0.0.1:9200/%%i" >nul 2>&1
  echo   deleted index %%i
)
echo.
echo Opening the live demo at http://localhost:8000
echo (Press Ctrl+C to stop the demo page. Then run stop_lab.bat)
echo.
python live_demo.py
pause
