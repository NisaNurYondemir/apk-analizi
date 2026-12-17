@echo off
rem v2 kuyruk durumu: ok / partial / failed / bekleyen ve loglarin son satirlari.
rem Kullanim: V2_DURUM.bat <nisa|isil>
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set PY=.venv\Scripts\python.exe) else (set PY=python)
"%PY%" -c "import json,sys,collections;from pathlib import Path;q=[l.strip() for l in open('queue_%~1.txt') if l.strip()];c=collections.Counter((json.loads(Path('runs_v2',s,'meta.json').read_text(encoding='utf-8')).get('status') if Path('runs_v2',s,'meta.json').exists() else 'bekliyor') for s in q);print(len(q),'APK:',dict(c))"
for %%f in (logs\v2_%~1_A.log logs\v2_%~1_B.log) do if exist %%f (echo == %%f & powershell -NoProfile -Command "Get-Content '%%f' -Tail 3")
