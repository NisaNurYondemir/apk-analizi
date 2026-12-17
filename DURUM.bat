@echo off
cd /d D:\bmt440
.venv\Scripts\python.exe -X utf8 -c "import csv,collections;r={x['sha256']:x for x in csv.DictReader(open('runs/_index.csv',encoding='utf-8'))};q=[l.strip() for f in ('kuyruk_A.txt','kuyruk_B.txt') for l in open(f) if l.strip()];c=collections.Counter(r[s]['status'] if s in r else 'bekliyor' for s in q);print('Kuyruk:',len(q),dict(c))"
if exist DURDUR (echo DURDUR isareti VAR - yeni APK baslamaz) else (echo DURDUR isareti yok)
echo --- Analiz A son satirlar ---
powershell -NoProfile -Command "Get-Content logs\batch_A.log -Tail 3"
echo --- Analiz B son satirlar ---
powershell -NoProfile -Command "Get-Content logs\batch_B.log -Tail 3"
pause
