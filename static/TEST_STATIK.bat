@echo off
REM ============================================================
REM  TEST_STATIK.bat  -  Isil'in PC'sinde benign bir APK ile deneme
REM  Kullanim: bir .apk / .xapk dosyasini bu .bat'in UZERINE SURUKLE-BIRAK.
REM  Cikti   : bu klasorde test_static\<sha>.json
REM ============================================================
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Bir APK dosyasini bu .bat dosyasinin uzerine surukleyip birakin.
  pause
  exit /b 1
)
set "PY=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
"%PY%" -c "import androguard, pyzipper, tldextract, pandas" 1>nul 2>nul || (
  echo Gerekli paketler kuruluyor ^(androguard, pyzipper, tldextract, pandas^)...
  "%PY%" -m pip install "androguard>=4.1,<5" pyzipper tldextract pandas
)
"%PY%" "%~dp0static_extract.py" --out "%~dp0test_static" --apk "%~1"
echo.
echo Cikti klasoru: %~dp0test_static
pause
