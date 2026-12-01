@echo off
title Cowrie Lab - STOP
cd /d "%~dp0"
echo Stopping the lab (data is kept)...
docker compose stop
echo.
echo Done. To free all RAM also quit Docker Desktop, then run:  wsl --shutdown
pause
