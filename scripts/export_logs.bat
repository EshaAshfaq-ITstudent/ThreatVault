@echo off
cd /d "%~dp0.."
node tools\data-pump.js backup
exit /b %errorlevel%
