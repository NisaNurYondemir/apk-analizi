"""Benign APK'ları apkeep ile APKPure'dan (gerekirse F-Droid'den) indirir.

Girdi: packages.txt, her satırda bir paket adı (sürüm yazılmazsa son sürüm). paket@sürüm de olur.
Çıktı: data/benign_apks/<sha256>.apk          ana (base) APK — örneğin kimliği bunun SHA-256'sı
       data/benign_apks/<sha256>.splits/*.apk split parçaları (yalnızca .xapk gelenlerde)
       data/meta/benign_downloads.csv

APKPure çoğu uygulamayı .xapk (zip: base APK + config.<abi>/<dpi>/<dil> split'leri + manifest.json)
olarak verir. Base APK ve split'ler ayrı dosyalar olarak saklanır; run_one.py `<sha>.splits/`
klasörü varsa hepsini tek kurulum oturumunda (pm install-create/write/commit) kurar.
Statik analiz base APK üzerinde yapılır; VT kontrolü base APK'nın SHA-256'sı ile yapılır.
OBB (oyun ek verisi) dosyaları alınmaz.

APKPure: apkeep 1.1.0 açık onay ister (USAGE-apkpure.md: bu kaynakta değiştirilmiş APK görülmüş).
Bu risk 04_vt_label.py'deki "benign = 0 motor" kuralıyla azaltılır (Zhu et al. 2020).

Kullanım: python 03_benign_download.py packages.txt [--source apk-pure|f-droid] [--workers 4]
"""
import argparse
import json
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import BENIGN_DIR, META, append_csv, read_csv, sha256_bytes, sha256_file

LOG = META / "benign_downloads.csv"
FIELDS = ["sha256", "package", "version", "source", "status", "format", "n_splits", "size_mb", "attempts", "error"]
LOCK = threading.Lock()


def find_apkeep() -> str:
    p = shutil.which("apkeep") or str(Path(__file__).resolve().parents[1] / "tools" / "apkeep" / "apkeep.exe")
    if not Path(p).exists():
        raise SystemExit("[!] apkeep bulunamadı: https://github.com/EFForg/apkeep/releases")
    return p


def store_apk(f: Path) -> tuple[str, int]:
    sha = sha256_file(f)
    dst = BENIGN_DIR / f"{sha}.apk"
    if not dst.exists():
        shutil.move(str(f), dst)
    return sha, 0


def store_xapk(f: Path) -> tuple[str, int]:
    """xapk'tan base ve split APK'ları çıkarır. Bunlar meşru (benign) mağaza dosyalarıdır."""
    with zipfile.ZipFile(f) as z:
        m = json.loads(z.read("manifest.json"))
        splits = m.get("split_apks") or []
        base_name = next((s["file"] for s in splits if s.get("id") == "base"), None)
        if base_name is None:  # eski biçim: tek APK, adı paket adı
            base_name = next(n for n in z.namelist() if n.endswith(".apk"))
        base = z.read(base_name)
        sha = sha256_bytes(base)
        (BENIGN_DIR / f"{sha}.apk").write_bytes(base)
        others = [s["file"] for s in splits if s.get("file") != base_name]
        if others:
            sd = BENIGN_DIR / f"{sha}.splits"
            sd.mkdir(exist_ok=True)
            for name in others:
                (sd / Path(name).name).write_bytes(z.read(name))
    return sha, len(others)


def fetch(line: str, idx: int, total: int, apkeep: str, source: str) -> None:
    pkg, _, ver = line.partition("@")
    extra = ["-o", "acknowledge_dangers=true"] if source == "apk-pure" else []
    for attempt in range(1, 4):  # geçici APKPure/ağ hataları için 3 deneme, artan bekleme
        row = {"package": pkg, "version": ver, "source": source}
        _try_once(line, apkeep, source, extra, row)
        if row["status"] in ("ok", "no_file"):
            break
        time.sleep(30 * attempt)
    row["attempts"] = attempt
    with LOCK:
        append_csv(LOG, row, FIELDS)
        print(f"[{idx}/{total}] {line} {row['status']} {row.get('format', '')} "
              f"{row.get('size_mb', '')}MB (deneme {attempt}) {row.get('error', '')}", flush=True)


def _try_once(line, apkeep, source, extra, row):
    with tempfile.TemporaryDirectory() as tmp:
        try:
            subprocess.run([apkeep, "-a", line, "-d", source, *extra, tmp],
                           check=True, timeout=900, capture_output=True)
        except subprocess.TimeoutExpired:
            row["status"] = "timeout"
        except subprocess.CalledProcessError as e:
            row["status"] = "failed"
            row["error"] = (e.stderr or e.stdout or b"").decode("utf-8", "replace").strip().replace("\n", " ")[-150:]
        else:
            files = [f for f in Path(tmp).iterdir() if f.is_file()]
            apk = next((f for f in files if f.suffix == ".apk"), None)
            xapk = next((f for f in files if f.suffix == ".xapk"), None)
            try:
                if apk:
                    size = apk.stat().st_size
                    sha, n = store_apk(apk)
                    row.update(sha256=sha, status="ok", format="apk", n_splits=n)
                elif xapk:
                    size = xapk.stat().st_size
                    sha, n = store_xapk(xapk)
                    row.update(sha256=sha, status="ok", format="xapk", n_splits=n)
                else:
                    size = 0
                    row["status"] = "no_file"  # apkeep başarılı dedi ama dosya yok (çoğunlukla bulunamadı)
                row["size_mb"] = round(size / 2**20, 1)
            except (zipfile.BadZipFile, KeyError, StopIteration, json.JSONDecodeError) as e:
                row["status"] = f"bad_xapk:{type(e).__name__}"  # yarım inmiş dosya


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("packages")
    ap.add_argument("--source", default="apk-pure")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    apkeep = find_apkeep()

    done = {(r["package"], r["version"]) for r in read_csv(LOG) if r.get("status") == "ok"}
    lines, seen = [], set()
    for l in open(args.packages, encoding="utf-8"):
        l = l.strip()
        if l and not l.startswith("#") and l not in seen:
            seen.add(l)
            lines.append(l)
    todo = [l for l in lines if tuple((l.partition("@")[0], l.partition("@")[2])) not in done]
    print(f"[i] {len(lines)} paket, {len(todo)} indirilecek ({args.workers} paralel)", flush=True)
    with ThreadPoolExecutor(args.workers) as ex:
        for i, l in enumerate(todo, 1):
            ex.submit(fetch, l, i, len(todo), apkeep, args.source)


if __name__ == "__main__":
    main()
