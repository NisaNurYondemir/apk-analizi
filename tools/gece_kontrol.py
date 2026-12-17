"""Gece izleme özeti: kuyruk durumu, log tazeliği, son sonuçlar, benign indirme ilerlemesi.
Yalnızca okur; hiçbir şeyi değiştirmez. Kullanım: .venv\Scripts\python.exe -X utf8 tools\gece_kontrol.py
"""
import collections
import csv
import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
now = time.time()
alarms = []

idx = {r["sha256"]: r for r in csv.DictReader(open(ROOT / "runs/_index.csv", encoding="utf-8"))}
print(time.strftime("%H:%M"), "itibarıyla")
for name in ("A", "B"):
    q = [l.strip() for l in open(ROOT / f"kuyruk_{name}.txt", encoding="utf-8") if l.strip()]
    c = collections.Counter(idx[s]["status"] if s in idx else "bekliyor" for s in q)
    log = ROOT / f"logs/batch_{name}.log"
    age = now - log.stat().st_mtime if log.exists() else 1e9
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    lines = [l for l in text.splitlines() if l.strip()]
    done = "Liste bitti" in text or "DURDUR dosyası görüldü" in text or "geçti: yeni APK" in text
    prog = [l for l in lines if l.startswith("[")]
    last = prog[-1].split("]")[0] + "]" if prog else "-"
    results = [l.strip() for l in lines if l.strip().startswith("-> ")][-5:]
    print(f"Kuyruk {name}: {len(q)} APK {dict(c)} | konum {last} | log {int(age)} sn önce"
          + (" | BİTTİ/DURDU" if done else ""))
    if not done and age > 600:
        alarms.append(f"Analiz {name}: log {int(age // 60)} dk'dır güncellenmiyor (takılma olabilir)")
    if len(results) == 5 and all("failed" in r for r in results):
        alarms.append(f"Analiz {name}: son 5 APK'nın hepsi failed")

allq = {l.strip() for n in "AB" for l in open(ROOT / f"kuyruk_{n}.txt", encoding="utf-8") if l.strip()}
tot = collections.Counter(idx[s]["status"] if s in idx else "bekliyor" for s in allq)
src = collections.Counter(idx[s].get("source") for s in allq if s in idx and idx[s]["status"] == "ok")
print("Toplam:", dict(tot), "| ok kaynak:", dict(src))

try:
    out = subprocess.run(["tasklist"], capture_output=True, text=True, timeout=30).stdout.lower()
    print("Emülatör süreçleri:", out.count("qemu-system"), "| python:", out.count("python.exe"))
except Exception as e:
    print("tasklist okunamadı:", e)

if (ROOT / "DURDUR").exists():
    print("DURDUR işareti VAR")

bd = ROOT / "data/meta/benign_downloads.csv"
if bd.exists():
    rows = list(csv.DictReader(open(bd, encoding="utf-8")))
    print("Benign indirme:", len(rows), "satır", dict(collections.Counter(r.get("status") for r in rows)),
          f"| son güncelleme {int((now - bd.stat().st_mtime) // 60)} dk önce")
print("Benign apk dosyası:", len(list((ROOT / "data/benign_apks").glob("*"))))

print("ALARM:" if alarms else "Alarm yok")
for a in alarms:
    print(" -", a)
