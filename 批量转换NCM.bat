@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

rem ---- locate Python (prefer py launcher) ----
set PYCMD=py -3
where py >nul 2>nul
if errorlevel 1 set PYCMD=python

%PYCMD% -c "import sys; assert sys.version_info >= (3, 8)" >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python 3.8+ not found.
  echo Install it from https://www.python.org/downloads/ and check "Add Python to PATH".
  pause
  exit /b 1
)

rem ---- ensure dependencies are installed ----
%PYCMD% -c "import Crypto" >nul 2>nul
if errorlevel 1 %PYCMD% -m pip install --disable-pip-version-check -q pycryptodome
%PYCMD% -c "import mutagen" >nul 2>nul
if errorlevel 1 %PYCMD% -m pip install --disable-pip-version-check -q mutagen

rem ---- run converter (drag & drop ncm files/folders here, or double-click to pick a folder) ----
%PYCMD% ncm_converter.py %*
set EC=%ERRORLEVEL%

echo.
echo Done, exit code %EC%. Press any key to close.
pause >nul
exit /b %EC%
