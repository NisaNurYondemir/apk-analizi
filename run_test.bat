@echo off
cd /d D:\bmt440
call D:\bmt440\ensure_emulator.bat >> logs\ensure.log 2>&1
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
if exist runs\2bc08df01ac6fb3ff482db03fd0db79dd868924d4456e8774b3f4929186a67d1 rmdir /s /q runs\2bc08df01ac6fb3ff482db03fd0db79dd868924d4456e8774b3f4929186a67d1
echo START %DATE% %TIME% > logs\test.log
.venv\Scripts\python.exe -u dynamic\run_one.py --apk "%USERPROFILE%\Downloads\hpl.apps.android.math_2.apk" --reset snapshot >> logs\test.log 2>&1
echo DONE %DATE% %TIME% >> logs\test.log
