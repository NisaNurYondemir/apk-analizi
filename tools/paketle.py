"""Veri paketi (N5): runs/ + data/meta/*.csv + data/static/*.json -> paket/veri_<ad>.zip

Pakete GİRMEZ: .apk / .xapk / .zip / .dex / .jar dosyaları, malware_zips, benign_apks, work/, tools/,
runs/_eski/ (yarıda kalmış eski denemeler). Paketlemeden önce seçilen dosyalar taranır; yasak
uzantı ya da içeriği APK/ZIP olan (PK başlıklı) bir dosya bulunursa paket YAZILMAZ ve listesi
logs/paket_<ad>_kontrol.txt'ye yazılır. Pcap/json/txt dosyaları PK ile başlamaz.

Kullanım: .venv\\Scripts\\python.exe -X utf8 tools\\paketle.py ara|final
"""
import collections
import csv
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "paket"
YASAK_UZANTI = {".apk", ".xapk", ".zip", ".dex", ".jar", ".apks"}
YASAK_KLASOR = {"_eski", "work", "tools", "malware_zips", "benign_apks", ".venv"}


def secilen() -> list[Path]:
    files = []
    for kok in ("runs", "runs_sure"):  # runs_sure: N6 süre deneyi (60/300 sn)
        if not (ROOT / kok).exists():
            continue
        for p in sorted((ROOT / kok).rglob("*")):
            if p.is_file() and not (YASAK_KLASOR & set(p.relative_to(ROOT).parts)):
                files.append(p)
    files += sorted((ROOT / "data" / "meta").glob("*.csv"))
    st = ROOT / "data" / "static"
    if st.exists():
        files += sorted(st.glob("*.json")) + sorted(st.glob("*.csv"))
    return files


def yasak_mi(p: Path) -> str | None:
    if p.suffix.lower() in YASAK_UZANTI:
        return "yasak uzantı"
    if YASAK_KLASOR & set(p.relative_to(ROOT).parts):
        return "yasak klasör"
    try:
        with open(p, "rb") as f:
            if f.read(4) == b"PK\x03\x04":
                return "içerik ZIP/APK (PK başlığı)"
    except OSError as e:
        return f"okunamadı: {e}"
    return None


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("ara", "final"):
        raise SystemExit("Kullanım: python tools\\paketle.py ara|final")
    ad = sys.argv[1]
    OUT_DIR.mkdir(exist_ok=True)
    kontrol = ROOT / "logs" / f"paket_{ad}_kontrol.txt"
    t0 = time.time()
    files = secilen()
    sorunlu = [(p, why) for p in files if (why := yasak_mi(p))]
    idx = list(csv.DictReader(open(ROOT / "runs" / "_index.csv", encoding="utf-8")))
    last = {}
    for r in idx:
        last[r["sha256"]] = r
    say = collections.Counter((r.get("source") or "?", r["status"]) for r in last.values())
    n_static = len(list((ROOT / "data" / "static").glob("*.json"))) if (ROOT / "data" / "static").exists() else 0
    with open(kontrol, "w", encoding="utf-8") as k:
        k.write(f"Paket: veri_{ad}.zip  oluşturma: {datetime.now():%Y-%m-%d %H:%M}\n")
        k.write(f"Seçilen dosya: {len(files)}  toplam {sum(p.stat().st_size for p in files) / 2**20:.0f} MB\n")
        k.write("runs/_index.csv (her sha'nın son durumu):\n")
        for (src, st), n in sorted(say.items()):
            k.write(f"  {src:8s} {st:8s} {n}\n")
        k.write(f"data/static/*.json: {n_static}\n")
        k.write(f"Yasak dosya kontrolü: {len(sorunlu)} sorunlu\n")
        for p, why in sorunlu:
            k.write(f"  YASAK: {p.relative_to(ROOT)}  ({why})\n")
    print(kontrol.read_text(encoding="utf-8"))
    if sorunlu:
        raise SystemExit("[!] Yasak dosya bulundu, paket YAZILMADI. Listeyi kontrol et.")
    dst = OUT_DIR / f"veri_{ad}.zip"
    tmp = dst.with_suffix(".zip.part")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as z:
        for i, p in enumerate(files, 1):
            z.write(p, p.relative_to(ROOT).as_posix())
            if i % 2000 == 0:
                print(f"  {i}/{len(files)} dosya", flush=True)
        z.write(kontrol, f"_paket_kontrol_{ad}.txt")
    with zipfile.ZipFile(tmp) as z:  # bütünlük testi
        bad = z.testzip()
    if bad:
        raise SystemExit(f"[!] ZIP testi başarısız: {bad}")
    tmp.replace(dst)
    msg = f"Bitti: {dst} ({dst.stat().st_size / 2**20:.0f} MB, {len(files)} dosya, {time.time() - t0:.0f} sn). ZIP testi geçti."
    print(msg)
    with open(kontrol, "a", encoding="utf-8") as k:
        k.write(msg + "\n")


if __name__ == "__main__":
    main()
