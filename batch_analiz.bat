@echo off
rem Iki emulatoru acar ve kuyruk_A.txt / kuyruk_B.txt listelerini calistirir.
rem Basarili (ok) APK'lar atlanir; partial/failed olanlar ve yarida kalan APK yeniden calisir.
rem Istege bagli: batch_analiz.bat 08:00  -> 08:00'den sonra yeni APK baslatmaz.
cd /d D:\bmt440
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
set UNTIL=
if not "%~1"=="" set UNTIL=--until %~1
echo START %DATE% %TIME% %UNTIL% > logs\batch_start.log
adb -s emulator-5554 emu kill >> logs\batch_start.log 2>&1
adb -s emulator-5556 emu kill >> logs\batch_start.log 2>&1
taskkill /f /im qemu-system-x86_64.exe >> logs\batch_start.log 2>&1
timeout /t 5 /nobreak >nul
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -port 5554 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 20 /nobreak >nul
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -port 5556 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 60 /nobreak >nul
adb devices >> logs\batch_start.log 2>&1
start "Analiz A" cmd /c ".venv\Scripts\python.exe -u dynamic\run_one.py --list kuyruk_A.txt --serial emulator-5554 --follow %UNTIL% > logs\batch_A.log 2>&1"
timeout /t 30 /nobreak >nul
start "Analiz B" cmd /c ".venv\Scripts\python.exe -u dynamic\run_one.py --list kuyruk_B.txt --serial emulator-5556 --follow %UNTIL% > logs\batch_B.log 2>&1"
echo baslatildi %TIME% >> logs\batch_start.log
