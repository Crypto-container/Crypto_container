@echo off
rem Optional: builds a single CryptoContainer.exe with the icon (console app).
setlocal
cd /d "%~dp0"
chcp 65001 >nul

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
    echo Python 3.10+ not found.
    pause
    exit /b 1
)

%PY% -m pip install -r requirements.txt pyinstaller
if errorlevel 1 ( pause & exit /b 1 )

%PY% -m PyInstaller --onefile --console --clean --noconfirm ^
    --name CryptoContainer --icon icon.ico ^
    --collect-submodules nacl --collect-submodules cryptography ^
    main.py
if errorlevel 1 ( pause & exit /b 1 )

echo.
echo Done: dist\CryptoContainer.exe
pause
endlocal
