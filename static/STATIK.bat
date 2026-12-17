@echo off
REM ============================================================
REM  BMT-440  STATIK.bat  -  statik cikarim (Gorev I2 / N4)
REM  Konum : D:\bmt440\static\STATIK.bat  (static_extract.py ile ayni klasor)
REM  Ne yapar: runs\_index.csv'de "ok" olan her APK icin
REM            data\static\<sha>.json uretir. Malware zip'leri
REM            yalnizca BELLEKTE acilir, diske APK yazilmaz.
REM  Tekrar calistirmak guvenlidir: ciktisi olanlari atlar.
REM  Log   : logs\static_YYYYMMDD_HHMM.log
REM ============================================================
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
set "ROOT=%CD%"
set "PY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%ROOT%\logs" mkdir "%ROOT%\logs"
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd_HHmm"') do set "TS=%%i"
set "LOG=%ROOT%\logs\static_%TS%.log"

echo Proje koku : %ROOT%
echo Log        : %LOG%
echo.

if not exist "%PY%" (
  echo HATA: %PY% bulunamadi. .venv proje kokunde olmali.>> "%LOG%"
  echo HATA: %PY% bulunamadi. .venv proje kokunde olmali.
  pause
  exit /b 1
)

REM --- Paket kontrolu. androguard zaten varsa SURUMUNE DOKUNULMAZ
REM     (run_one.py de kullaniyor); yalnizca eksik olan kucuk paketler kurulur.
"%PY%" -c "import androguard" 1>nul 2>nul || (
  echo androguard yok, kuruluyor...
  "%PY%" -m pip install "androguard>=4.1,<5" >> "%LOG%" 2>&1
)
"%PY%" -c "import pyzipper" 1>nul 2>nul || (
  echo pyzipper kuruluyor...
  "%PY%" -m pip install pyzipper >> "%LOG%" 2>&1
)
"%PY%" -c "import tldextract" 1>nul 2>nul || (
  echo tldextract kuruluyor...
  "%PY%" -m pip install tldextract >> "%LOG%" 2>&1
)
"%PY%" -c "import androguard, pyzipper, tldextract; print('androguard', androguard.__version__)" >> "%LOG%" 2>&1
if errorlevel 1 (
  echo HATA: paketler yuklenemedi, log dosyasina bakin: %LOG%
  pause
  exit /b 1
)

echo Statik cikarim basliyor (dusuk oncelik, emulatorlerle paralel calisabilir)...
"%PY%" "%~dp0static_extract.py" --root "%ROOT%" --log "%LOG%" --include-controls %*
set "RC=%ERRORLEVEL%"
echo.
echo Bitti (kod %RC%). Hatalar: %ROOT%\data\static\static_errors.csv
echo Log: %LOG%
pause
exit /b %RC%
