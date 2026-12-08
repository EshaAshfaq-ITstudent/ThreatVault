@echo off
cd /d "%~dp0.."
REM Enter a backup filename at the prompt to run an isolated restore test.
node tools\data-pump.js restore
exit /b %errorlevel%
