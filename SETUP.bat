@echo off
title ThreatVault one click setup
cd /d "%~dp0"
echo ============================================================
echo   ThreatVault setup: database, sample logs and web app
echo ============================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo [X] Node.js is not installed. Install it from https://nodejs.org then run SETUP.bat again.
  pause
  exit /b 1
)
where sqlplus >nul 2>nul
if errorlevel 1 (
  echo [X] SQL*Plus not found. Is Oracle 21c XE installed and running?
  pause
  exit /b 1
)
echo [OK] Node.js and SQL*Plus found.

if not exist C:\threatvault_dump mkdir C:\threatvault_dump
echo [OK] Folder C:\threatvault_dump ready.
echo.

set /p SYS_PWD=Type your Oracle SYSTEM password and press Enter: 

REM Save the password into both config files
(
echo DEFINE conn   = localhost:1521/XEPDB1
echo DEFINE pwd    = tvpass123
echo DEFINE syspwd = %SYS_PWD%
echo DEFINE dpdir  = C:\threatvault_dump
) > sql\config.sql
(
echo @echo off
echo set TV_CONN=localhost:1521/XEPDB1
echo set TV_PWD=tvpass123
echo set SYS_PWD=%SYS_PWD%
) > scripts\config.bat

echo.
echo ===== Step 1 of 4: installing Node packages =====
call npm install
if errorlevel 1 ( echo [X] npm install failed. & pause & exit /b 1 )
if not exist .env copy .env.example .env >nul

echo.
echo ===== Step 2 of 4: creating the Oracle database =====
cd sql
echo exit | sqlplus -L system/%SYS_PWD%@localhost:1521/XEPDB1 @install.sql
cd ..

echo.
echo ===== Step 3 of 4: generating and loading sample logs =====
call npm run generate
where sqlldr >nul 2>nul
if errorlevel 1 (
  echo sqlldr not found, loading with Node.js instead...
  call npm run load
) else (
  call scripts\load_logs.bat
  cd /d "%~dp0"
)

echo.
echo ===== Step 4 of 4: checking everything =====
call npm run check

echo.
echo ============================================================
echo   Setup finished. Double click START.bat to open the website.
echo   Login: admin / admin123
echo ============================================================
pause
