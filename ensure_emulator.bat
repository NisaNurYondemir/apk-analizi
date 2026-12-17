@echo off
REM Emülatör çalışmıyorsa clean snapshot'tan (ses kapalı, grafik kartı modu) başlatır ve açılmasını bekler.
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
adb devices | find "emulator-5554" >nul
if %ERRORLEVEL%==0 goto ok
echo emulator kapali, baslatiliyor %TIME%
start "" "%LOCALAPPDATA%\Android\Sdk\emulator\emulator.exe" -avd bmt440_base -gpu host -no-audio -snapshot clean -no-snapshot-save -no-boot-anim
adb wait-for-device
set N=0
:boot
set /a N+=1
if %N% GTR 100 (
  echo BOOT TIMEOUT
  goto ok
)
timeout /t 3 /nobreak >nul
set BC=0
for /f "delims=" %%i in ('adb shell getprop sys.boot_completed 2^>nul') do set BC=%%i
if not "%BC:~0,1%"=="1" goto boot
echo emulator hazir %TIME%
:ok
