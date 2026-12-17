@echo off
REM ============================================================
REM  OZELLIK.bat  -  Nisa'nin PC'sinde: yalnizca OZELLIK tablolarini uretir
REM  Konum : D:\bmt440\static\  (Isil'in kod dosyalariyla ayni klasor)
REM  Neden : 2,5 GB veri paketini tasimak yerine birkac MB'lik csv tasimak.
REM  Cikti : D:\bmt440\ozellik_paketi.zip  -> bunu Isil'in konusuna yukleyin
REM  Malware zip'lerine DOKUNMAZ; yalnizca runs\ ve data\static, data\meta okunur.
REM ============================================================
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
set "ROOT=%CD%"
set "PY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%ROOT%\logs" mkdir "%ROOT%\logs"
set "LOG=%ROOT%\logs\ozellik.log"
if not exist "%PY%" (
  echo HATA: %PY% yok
  pause
  exit /b 1
)
"%PY%" -c "import pandas, dpkt, tldextract" 1>nul 2>nul || (
  echo Eksik paketler kuruluyor ^(pandas, dpkt, tldextract^)...
  "%PY%" -m pip install pandas dpkt tldextract >> "%LOG%" 2>&1
)
if exist "%ROOT%\results_ozellik" rmdir /s /q "%ROOT%\results_ozellik"
echo Ozellikler hesaplaniyor (pcap'ler okunuyor, birkac dakika surebilir)...
"%PY%" "%~dp0run_all_analysis.py" --root "%ROOT%" --out "%ROOT%\results_ozellik" --features-only > "%LOG%" 2>&1
if errorlevel 1 (
  echo HATA olustu. Log: %LOG%
  type "%LOG%" | more
  pause
  exit /b 1
)
type "%LOG%"
if exist "%ROOT%\ozellik_paketi.zip" del "%ROOT%\ozellik_paketi.zip"
powershell -NoProfile -Command "Compress-Archive -Path '%ROOT%\results_ozellik\*' -DestinationPath '%ROOT%\ozellik_paketi.zip'"
echo.
echo BITTI. Isil'in konusuna yuklenecek dosya: %ROOT%\ozellik_paketi.zip
pause
