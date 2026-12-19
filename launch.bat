@echo off
rem Crypto Container - launcher. Opens a console with the full menu.
setlocal
cd /d "%~dp0"
title Crypto Container
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
    echo Python 3.10+ not found. Install it from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH" during installation.
    pause
    exit /b 1
)

rem First run: install dependencies if they are missing.
%PY% -c "import nacl, cryptography" >nul 2>nul
if errorlevel 1 (
    echo Installing dependencies, please wait...
    %PY% -m pip install -r requirements.txt
    if errorlevel 1 (
        echo Dependency installation failed.
        pause
        exit /b 1
    )
)

%PY% main.py %*
set "CODE=%ERRORLEVEL%"
if not "%CODE%"=="0" (
    echo.
    echo Program finished with code %CODE%.
    pause
)
endlocal
