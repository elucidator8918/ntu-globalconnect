@echo off
rem ntu-vpn.cmd - entry point for auto-ntu-login on Windows.
rem   ntu-vpn.cmd setup [--reset] | harden | on | off | status | log | code | setkey | tray | tray-install | tray-uninstall
rem "setup" first creates the Python environment in %LOCALAPPDATA%\ntu-vpn\venv (Playwright, keyring,
rem pyotp, psutil, pystray) and the headless Chromium; every other command runs ntu_vpn.py in it.
rem Keep this file pure ASCII.
setlocal
set "HERE=%~dp0"
set "STATE=%LOCALAPPDATA%\ntu-vpn"
set "VPY=%STATE%\venv\Scripts\python.exe"

if /I "%~1"=="setup" goto setup
if not exist "%VPY%" (
  echo ERROR: Not set up yet. Run: "%~f0" setup 1>&2
  exit /b 3
)
"%VPY%" "%HERE%ntu_vpn.py" %*
exit /b %ERRORLEVEL%

:setup
if exist "%VPY%" goto packages
call :findpython
if errorlevel 1 exit /b 1
echo ==^> Creating the Python environment in %STATE%\venv
if not exist "%STATE%" mkdir "%STATE%"
%BASEPY% -m venv "%STATE%\venv"
if errorlevel 1 exit /b 1

:packages
echo ==^> Installing Python packages (Playwright, keyring, pyotp, psutil, pystray)
"%VPY%" -m pip install --disable-pip-version-check -q --upgrade pip
"%VPY%" -m pip install --disable-pip-version-check -q -r "%HERE%requirements.txt"
if errorlevel 1 exit /b 1
echo ==^> Installing headless Chromium for the Microsoft sign-in
"%VPY%" -m playwright install chromium
if errorlevel 1 exit /b 1
"%VPY%" "%HERE%ntu_vpn.py" %*
exit /b %ERRORLEVEL%

:findpython
set "BASEPY="
where py >nul 2>nul
if not errorlevel 1 (
  py -3 -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3, 10) else 1)" >nul 2>nul
  if not errorlevel 1 (
    set "BASEPY=py -3"
    exit /b 0
  )
)
where python >nul 2>nul
if not errorlevel 1 (
  python -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3, 10) else 1)" >nul 2>nul
  if not errorlevel 1 (
    set "BASEPY=python"
    exit /b 0
  )
)
echo ERROR: Python 3.10 or newer is needed. Install it from https://www.python.org/downloads/ 1>&2
echo        (tick "Add python.exe to PATH"), then run setup again. 1>&2
exit /b 1
