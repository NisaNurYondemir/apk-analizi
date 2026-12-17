@echo off
cd /d D:\bmt440
if exist BENIGN_DURDUR del BENIGN_DURDUR
start "Benign indirme (F-Droid)" cmd /k ".venv\Scripts\python.exe -X utf8 -u collect\benign_gece.py --no-apkpure"
