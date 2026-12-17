@echo off
rem Hemen durdurma: analiz, emulatorler ve adb kapatilir. Yarida kalan tek APK, DEVAM.bat ile bastan yeniden yapilir.
rem Tamamlanan (ok) APK'lar kaybolmaz.
cd /d D:\bmt440
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
echo %DATE% %TIME% > DURDUR
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*run_one.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
taskkill /f /im qemu-system-x86_64.exe >nul 2>&1
taskkill /f /im emulator.exe >nul 2>&1
adb kill-server >nul 2>&1
echo.
echo Analiz durduruldu. Bilgisayari kapatabilir ya da baska is icin kullanabilirsin.
echo Devam etmek icin: DEVAM.bat
echo.
pause
