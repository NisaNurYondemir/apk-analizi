@echo off
cd /d D:\bmt440
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
set LOG=D:\bmt440\logs\setup.log
echo START %DATE% %TIME% > %LOG%
adb emu kill >> %LOG% 2>&1
taskkill /f /im qemu-system-x86_64.exe >> %LOG% 2>&1
timeout /t 5 /nobreak >nul
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -gpu host -no-audio -no-snapshot-load -no-boot-anim
echo emulator baslatildi %TIME% >> %LOG%
adb wait-for-device
set N=0
:boot
set /a N+=1
if %N% GTR 120 (
  echo BOOT TIMEOUT %TIME% >> %LOG%
  goto end
)
timeout /t 3 /nobreak >nul
set BC=0
for /f "delims=" %%i in ('adb shell getprop sys.boot_completed 2^>nul') do set BC=%%i
if not "%BC:~0,1%"=="1" goto boot
echo boot ok %TIME% (deneme %N%) >> %LOG%
echo sistemin oturmasi bekleniyor (120 sn) >> %LOG%
timeout /t 120 /nobreak >nul
adb root >> %LOG% 2>&1
timeout /t 3 /nobreak >nul
adb wait-for-device
adb uninstall hpl.apps.android.math >> %LOG% 2>&1
adb shell rm -f /data/local/tmp/t.apk /data/local/tmp/target.apk /data/local/tmp/cap.pcap >> %LOG% 2>&1
adb push tools\frida-server /data/local/tmp/frida-server >> %LOG% 2>&1
adb shell chmod 755 /data/local/tmp/frida-server >> %LOG% 2>&1
adb shell svc power stayon true >> %LOG% 2>&1
adb shell settings put system screen_off_timeout 2147483647 >> %LOG% 2>&1
adb shell settings put global window_animation_scale 0 >> %LOG% 2>&1
adb shell settings put global transition_animation_scale 0 >> %LOG% 2>&1
adb shell settings put global animator_duration_scale 0 >> %LOG% 2>&1
echo --- tmp ve paketler >> %LOG%
adb shell ls -l /data/local/tmp/ >> %LOG% 2>&1
adb shell pm list packages -3 >> %LOG% 2>&1
echo --- snapshot >> %LOG%
adb emu avd snapshot delete clean >> %LOG% 2>&1
adb emu avd snapshot save clean >> %LOG% 2>&1
adb emu avd snapshot list >> %LOG% 2>&1
:end
echo DONE %DATE% %TIME% >> %LOG%
