@echo off
REM ============================================================
REM  ANALIZ.bat  -  Isil: tum analizi tek komutla calistirir (I5-I6)
REM  Kullanim: veri klasorunu (icinde runs\ ve data\ olan klasor)
REM            bu .bat'in UZERINE SURUKLE-BIRAK.
REM  Cikti   : bu klasorde results\  (csv + png + REPORT_NUMBERS.md)
REM ============================================================
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Veri klasorunu ^(runs ve data klasorlerini iceren^) bu .bat'in uzerine surukleyip birakin.
  pause
  exit /b 1
)
set "PY=python"
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
"%PY%" -c "import androguard, pandas, dpkt, sklearn, xgboost, shap, matplotlib, scipy, tldextract" 1>nul 2>nul || (
  echo Gerekli paketler kuruluyor...
  "%PY%" -m pip install -r "%~dp0requirements.txt"
)
"%PY%" "%~dp0run_all_analysis.py" --root "%~1" --out "%~dp0results"
echo.
echo Cikti: %~dp0results   (once REPORT_NUMBERS.md dosyasina bakin)
pause
