@echo off
rem Benign indirme (APKPure + F-Droid) + VT etiketi + kuyruga ekleme. gece_parti.ps1 yerine gecer.
rem Durdurmak icin BENIGN_DURDUR.bat. Kaldigi yerden surdurmek icin tekrar BENIGN.bat.
rem Log: logs\benign_gece.log (ozet ve cikis kodlari), logs\benign_dl_*.log, logs\benign_vt.log
cd /d D:\bmt440
if exist BENIGN_DURDUR del BENIGN_DURDUR
start "Benign indirme" cmd /k ".venv\Scripts\python.exe -X utf8 -u collect\benign_gece.py %*"
