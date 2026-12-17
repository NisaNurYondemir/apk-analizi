@echo off
rem Veri paketi (N5). Kullanim: PAKETLE.bat ara   ya da   PAKETLE.bat final
rem Cikti: D:\bmt440\paket\veri_<ad>.zip  Kontrol listesi: logs\paket_<ad>_kontrol.txt
cd /d D:\bmt440
set AD=%1
if "%AD%"=="" set AD=ara
.venv\Scripts\python.exe -X utf8 -u tools\paketle.py %AD%
pause
