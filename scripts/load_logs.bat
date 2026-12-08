@echo off
cd /d "%~dp0.."
node tools\load-logs.js
exit /b %errorlevel%
