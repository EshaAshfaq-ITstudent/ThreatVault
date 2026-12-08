@echo off
title ThreatVault web app
cd /d "%~dp0"
echo Starting ThreatVault at http://localhost:3000  (close this window to stop it)
start "" http://localhost:3000
call npm start
pause
