@echo off
rem N6 sure deneyi: secilen 10 APK (5 malware + 5 benign, seed 440, tools\sure_secim.py)
rem 60 sn -> runs_sure\d060, 300 sn -> runs_sure\d300 ; 180 sn sonuclari mevcut runs\ klasorunden.
rem Her emulator kendi 5 APK'sini once 60, sonra 300 sn calistirir, bitince emulatoru kapatir. ~35-40 dk.
cd /d D:\bmt440
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
if not exist runs_sure mkdir runs_sure
if exist DURDUR del DURDUR
echo SURE START %DATE% %TIME% > logs\sure_start.log
.venv\Scripts\python.exe tools\sure_secim.py D:\bmt440 >> logs\sure_start.log 2>&1
adb -s emulator-5554 emu kill >> logs\sure_start.log 2>&1
adb -s emulator-5556 emu kill >> logs\sure_start.log 2>&1
timeout /t 5 /nobreak >nul
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -port 5554 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 20 /nobreak >nul
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -port 5556 -read-only -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
timeout /t 60 /nobreak >nul
adb devices >> logs\sure_start.log 2>&1
start "Sure A" cmd /c "(.venv\Scripts\python.exe -u dynamic\run_one.py --list sure_A.txt --serial emulator-5554 --duration 60 --out runs_sure\d060 & .venv\Scripts\python.exe -u dynamic\run_one.py --list sure_A.txt --serial emulator-5554 --duration 300 --out runs_sure\d300 & echo SURE_A_BITTI & adb -s emulator-5554 emu kill) > logs\sure_A.log 2>&1"
timeout /t 30 /nobreak >nul
start "Sure B" cmd /c "(.venv\Scripts\python.exe -u dynamic\run_one.py --list sure_B.txt --serial emulator-5556 --duration 60 --out runs_sure\d060 & .venv\Scripts\python.exe -u dynamic\run_one.py --list sure_B.txt --serial emulator-5556 --duration 300 --out runs_sure\d300 & echo SURE_B_BITTI & adb -s emulator-5556 emu kill) > logs\sure_B.log 2>&1"
echo baslatildi %TIME% >> logs\sure_start.log
