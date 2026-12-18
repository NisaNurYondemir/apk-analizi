"""Gece bekçisi (v2 ana koşu). Kuyruk mantığına, v2 koduna ve verilere dokunmaz.

Her 10 dk queue_<host>.txt içindeki APK'lardan ok+partial+failed sayısını sayar.
25 dk hiç artış yoksa: bu makinedeki run_one.py (bu kuyruk) süreçlerini ve bmt440_base
emülatörlerini kapatır, adb'yi yeniden başlatır, V2_BASLAT.bat <host> <bitiş> 2 ile
kuyruğu kaldığı yerden sürdürür (run_one --follow 'ok' olanları atlar; yarıda kalan
APK aynı seri numarasıyla yeniden denenir, eski dosyaları runs_v2/_eski'ye taşınır).
En fazla 3 yeniden başlatma; sonra çıkış kodu 2 ile durur (bildirimi çağıran oturum gönderir).
Bitiş saatinde, DURDUR dosyası görülünce ya da kuyruk bitince çıkış kodu 0 ile durur.
Her şey bekci_log.txt'ye saatiyle yazılır.

Kullanım: python tools/bekci.py nisa 09:00
"""
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST = sys.argv[1] if len(sys.argv) > 1 else "nisa"
UNTIL = sys.argv[2] if len(sys.argv) > 2 else "09:00"
CHECK_S = 600
STALL_S = 25 * 60
MAX_RESTARTS = 3
LOG = ROOT / "bekci_log.txt"
QUEUE = ROOT / f"queue_{HOST}.txt"
RUNS = ROOT / "runs_v2"


def log(msg: str) -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def counts() -> tuple[int, int, dict]:
    q = list(dict.fromkeys(l.strip() for l in open(QUEUE, encoding="utf-8") if l.strip()))
    c: dict[str, int] = {}
    for s in q:
        m = RUNS / s / "meta.json"
        st = "bekliyor"
        if m.exists():
            try:
                st = json.loads(m.read_text(encoding="utf-8")).get("status") or "?"
            except (OSError, ValueError):
                st = "?"
        c[st] = c.get(st, 0) + 1
    done = sum(c.get(k, 0) for k in ("ok", "partial", "failed"))
    return done, len(q), c


def ps(cmd: str) -> str:
    r = subprocess.run(["powershell", "-NoProfile", "-Command", cmd],
                       capture_output=True, text=True, errors="replace")
    return (r.stdout + r.stderr).strip()


def restart(n: int) -> None:
    log(f"YENIDEN BASLATMA {n}/{MAX_RESTARTS}: run_one ({QUEUE.name}) ve bmt440_base emulatorleri kapatiliyor")
    out = ps(
        "Get-CimInstance Win32_Process | Where-Object { "
        f"($_.CommandLine -like '*run_one.py*' -and $_.CommandLine -like '*{QUEUE.name}*') -or "
        "(($_.Name -eq 'emulator.exe' -or $_.Name -like 'qemu-system*') -and $_.CommandLine -like '*bmt440_base*') "
        "} | ForEach-Object { \"$($_.ProcessId) $($_.Name)\"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }")
    log("  kapatilan: " + (out.replace("\n", ", ") or "yok"))
    adb = Path.home() / "AppData/Local/Android/Sdk/platform-tools/adb.exe"
    adb_cmd = str(adb) if adb.exists() else "adb"
    subprocess.run([adb_cmd, "kill-server"], capture_output=True)
    time.sleep(5)
    subprocess.run([adb_cmd, "start-server"], capture_output=True)
    start_log = ROOT / "logs" / f"v2_{HOST}_start.log"
    if start_log.exists():  # V2_BASLAT bu dosyanın üzerine yazar; öncekini sakla
        start_log.replace(start_log.with_name(f"v2_{HOST}_start_bekci{n}_{datetime.now():%H%M}.log"))
    subprocess.Popen(["cmd.exe", "/c", str(ROOT / "V2_BASLAT.bat"), HOST, UNTIL, "2"],
                     cwd=str(ROOT), creationflags=subprocess.CREATE_NEW_CONSOLE)
    log(f"  V2_BASLAT.bat {HOST} {UNTIL} 2 baslatildi (emulatorler ~2 dk icinde acilir)")


def main() -> int:
    h, m = map(int, UNTIL.split(":"))
    end = datetime.now().replace(hour=h, minute=m, second=0, microsecond=0)
    if end <= datetime.now():
        log(f"bitis saati {UNTIL} gecmis; bekci baslamadi")
        return 0
    done, total, c = counts()
    log(f"BEKCI BASLADI host={HOST} bitis={UNTIL} kontrol={CHECK_S // 60}dk esik={STALL_S // 60}dk "
        f"azami={MAX_RESTARTS}; ilerleme {done}/{total} {c}")
    last_done, last_change, restarts = done, time.time(), 0
    while True:
        time.sleep(CHECK_S)
        if datetime.now() >= end:
            done, total, c = counts()
            log(f"bitis saati {UNTIL}: bekci duruyor (koşu yeni APK başlatmıyor); ilerleme {done}/{total} {c}")
            return 0
        if (ROOT / "DURDUR").exists():
            log("DURDUR dosyasi goruldu: elle durdurulmus, bekci yeniden baslatmadan duruyor")
            return 0
        done, total, c = counts()
        if done > last_done:
            last_done, last_change = done, time.time()
        idle = (time.time() - last_change) / 60
        log(f"kontrol: {done}/{total} {c}; son artistan beri {idle:.0f} dk")
        if done >= total:
            log("kuyruk tamamlandi; bekci duruyor")
            return 0
        if time.time() - last_change >= STALL_S:
            if restarts >= MAX_RESTARTS:
                log(f"TAKILDI ve {MAX_RESTARTS} yeniden baslatma hakki bitti: bekci duruyor, bildirim gerekiyor")
                return 2
            restarts += 1
            restart(restarts)
            last_change = time.time()


if __name__ == "__main__":
    sys.exit(main())
