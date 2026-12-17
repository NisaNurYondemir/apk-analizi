@echo off
rem Takilan ya da durdurulan analizi yeniden baslatir: eski analiz pencereleri, emulatorler ve adb kapatilir,
rem DURDUR isareti silinir, sonra batch_analiz.bat calistirilir. Basarili APK'lar otomatik atlanir.
rem Istege bagli: restart_all.bat 08:00
cd /d D:\bmt440
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
echo RESTART %DATE% %TIME% > logs\restart.log
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*run_one.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >> logs\restart.log 2>&1
taskkill /f /im qemu-system-x86_64.exe >> logs\restart.log 2>&1
taskkill /f /im emulator.exe >> logs\restart.log 2>&1
adb kill-server >> logs\restart.log 2>&1
timeout /t 5 /nobreak >nul
adb start-server >> logs\restart.log 2>&1
if exist logs\batch_A.log copy /y logs\batch_A.log logs\batch_A_onceki.log >nul
if exist logs\batch_B.log copy /y logs\batch_B.log logs\batch_B_onceki.log >nul
if exist DURDUR del DURDUR
echo temizlendi %TIME% >> logs\restart.log
call batch_analiz.bat %1
