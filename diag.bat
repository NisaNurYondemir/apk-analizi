@echo off
cd /d D:\bmt440
call D:\bmt440\ensure_emulator.bat >> logs\ensure.log 2>&1
set PATH=%PATH%;%LOCALAPPDATA%\Android\Sdk\platform-tools
echo START %DATE% %TIME% > logs\diag.log
.venv\Scripts\python.exe -u dynamic\diag.py >> logs\diag.log 2>&1
echo DONE %DATE% %TIME% >> logs\diag.log
