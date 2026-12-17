@echo off
REM ============================================================
REM  BMT-440  STATIK_YENIDEN.bat  -  APKiD eklendikten sonra
REM  TUM APK'lar icin statik ciktilari yeniden uretir (--force).
REM  APKiD malware APK'sini BELLEKTEN tarar, diske APK yazilmaz.
REM  Konum: D:\bmt440\static\ (STATIK.bat ile ayni klasor)
REM ============================================================
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
set "PY=%CD%\.venv\Scripts\python.exe"
"%PY%" -c "import apkid; from apkid.rules import RulesManager; RulesManager().load(); print('APKiD', apkid.__version__)" || (
  echo HATA: APKiD .venv icinde calismiyor. Claude'a haber verin.
  pause
  exit /b 1
)
call "%~dp0STATIK.bat" --force
