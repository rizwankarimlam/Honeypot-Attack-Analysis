@echo off
title Web Demo - STOP
taskkill /F /FI "WINDOWTITLE eq WEBDEMO-1-site*" >nul 2>&1
taskkill /F /FI "WINDOWTITLE eq WEBDEMO-2-attacker*" >nul 2>&1
taskkill /F /FI "WINDOWTITLE eq WEBDEMO-3-dashboard*" >nul 2>&1
echo The three web demo systems are stopped.
pause
