@echo off
rem v2 ana kosu. Klasorden bagimsiz: bu .bat'in bulundugu klasor proje kokudur.
rem Kullanim:  V2_BASLAT.bat <nisa|isil> [BITIS_SAATI] [EMULATOR_SAYISI]
rem   ornek:   V2_BASLAT.bat isil 09:00 2
rem Kuyruk: queue_<host>.txt ; cikti: runs_v2\ ; loglar: logs\v2_<host>_*.log
rem Istege bagli ortam degiskenleri: BMT_AVD (varsayilan bmt440_base), BMT_EMULATOR (emulator.exe yolu),
rem   BMT_PYTHON (python.exe yolu; varsayilan .venv\Scripts\python.exe, yoksa python)
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Kullanim: V2_BASLAT.bat ^<nisa^|isil^> [BITIS_SAATI] [EMULATOR_SAYISI]
  exit /b 1
)
set HOST=%~1
set UNTIL=
if not "%~2"=="" set UNTIL=--until %~2
set NEMU=%~3
if "%NEMU%"=="" set NEMU=2
if "%BMT_AVD%"=="" set BMT_AVD=bmt440_base
if "%BMT_EMULATOR%"=="" set BMT_EMULATOR=%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe
if "%BMT_PYTHON%"=="" (
  if exist ".venv\Scripts\python.exe" (set BMT_PYTHON=.venv\Scripts\python.exe) else (set BMT_PYTHON=python)
)
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
if not exist logs mkdir logs
if not exist "queue_%HOST%.txt" (
  echo queue_%HOST%.txt bulunamadi
  exit /b 1
)
if exist DURDUR del DURDUR
echo START %DATE% %TIME% host=%HOST% until=%~2 nemu=%NEMU% > logs\v2_%HOST%_start.log
"%BMT_PYTHON%" tools\env_check.py --avd %BMT_AVD% >> logs\v2_%HOST%_start.log 2>&1

start "" "%BMT_EMULATOR%" -avd %BMT_AVD% -port 5554 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 30 /nobreak >nul
start "v2 A" cmd /c ""%BMT_PYTHON%" -u dynamic\run_one.py --list queue_%HOST%.txt --follow --serial emulator-5554 --host-id %HOST% --avd %BMT_AVD% --out runs_v2 %UNTIL% >> logs\v2_%HOST%_A.log 2>&1"
if "%NEMU%"=="1" goto done
timeout /t 30 /nobreak >nul
start "" "%BMT_EMULATOR%" -avd %BMT_AVD% -port 5556 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 60 /nobreak >nul
start "v2 B" cmd /c ""%BMT_PYTHON%" -u dynamic\run_one.py --list queue_%HOST%.txt --follow --serial emulator-5556 --host-id %HOST% --avd %BMT_AVD% --out runs_v2 %UNTIL% >> logs\v2_%HOST%_B.log 2>&1"
:done
echo baslatildi %TIME% >> logs\v2_%HOST%_start.log
endlocal
