"""Gece benign toplama düzenleyicisi (gece_parti.ps1'in yerine; PowerShell kullanılmaz).

Üç iş parçacığı birlikte çalışır:
  apkpure : data/meta/chunks/chunk_XX.txt partilerini sırayla 03_benign_download.py ile indirir.
  fdroid  : F-Droid dizininden aday seçer; önce APK'nın SHA-256'sını (dizinde yazılı) VT'de sorgular,
            yalnızca VT'de 0 motor olanları indirir. Bant genişliği ve VT kotası boşa harcanmaz.
  etiket  : birkaç dakikada bir 04_vt_label.py benign + 05_benign_queue.py çalıştırır.

Etiket kuralı 04_vt_label.py ile aynıdır: benign = VT'de 0 motor (Zhu et al. 2020); VT'de yoksa dışlanır.
VT ücretsiz API: dakikada 4 istek; tüm VT istekleri tek kilitle sıraya girer.
Her alt adımın çıkış kodu loga yazılır (logs/benign_gece.log, indirme çıktıları logs/benign_dl_*.log).

Durma koşulları:
  - VT-temiz ve diskte olan benign sayısı HEDEF'e ulaşınca yeni indirme başlatılmaz.
  - D:\\bmt440\\BENIGN_DURDUR dosyası varsa yeni iş başlatılmaz, düzenleyici kapanır.
  - İndirmeler bitip etiketlenmemiş APK kalmayınca D:\\bmt440\\BENIGN_BITTI yazılır;
    run_one.py --follow bunu görünce kuyruğu bitirip kapanır.

Kullanım: BENIGN.bat (çift tıkla) ya da
  .venv\\Scripts\\python.exe -X utf8 -u collect\\benign_gece.py [--hedef 320] [--apkpure-workers 1]
API anahtarı yalnızca VT_API_KEY ortam değişkeninden okunur; hiçbir yere yazılmaz.
"""
import argparse
import csv
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests

from common import BENIGN_DIR, META, ROOT, append_csv, env_key, read_csv

PY = sys.executable
HERE = Path(__file__).resolve().parent
LOGDIR = ROOT / "logs"
LOG = LOGDIR / "benign_gece.log"
STATE = META / "benign_gece_state.json"
VT_LABELS = META / "vt_labels.csv"
VT_FIELDS = ["sha256", "klass", "malicious", "suspicious", "undetected",
             "first_submission", "year", "vt_label", "status"]
FD_CAND = META / "fdroid_candidates_v2.csv"  # v2: apkName sütunu eklendi
FD_VT = META / "fdroid_vt.csv"
FD_VT_FIELDS = ["package", "version", "sha256"] + VT_FIELDS[1:]
FD_REPO = "https://f-droid.org/repo"
FD_INDEX = f"{FD_REPO}/index-v1.jar"
DL_FIELDS = ["sha256", "package", "version", "source", "status", "format", "n_splits", "size_mb", "attempts", "error"]
STOP = ROOT / "BENIGN_DURDUR"
DONE = ROOT / "BENIGN_BITTI"

VT_LOCK = threading.Lock()
LOG_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()
finished = {"apkpure": False, "fdroid": False}


def log(msg: str) -> None:
    line = f"{datetime.now():%H:%M:%S} {msg}"
    with LOG_LOCK:
        print(line, flush=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def run_step(name: str, args: list[str], logfile: Path, timeout: int | None = None) -> int:
    """Alt betiği çalıştırır; çıktısı logfile'a, çıkış kodu ana loga yazılır."""
    t0 = time.time()
    with open(logfile, "a", encoding="utf-8") as f:
        f.write(f"=== {datetime.now():%H:%M:%S} {name}\n")
        f.flush()
        try:
            rc = subprocess.run([PY, "-X", "utf8", "-u", *args], cwd=HERE, stdout=f,
                                stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            rc = -999
    log(f"{name}: çıkış kodu {rc}, {time.time() - t0:.0f} sn" + ("  <-- HATA, ayrıntı: " + logfile.name if rc else ""))
    return rc


def load_state() -> dict:
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    # chunk_00 16 Aralık gecesi iki kez işlendi
    return {"apkpure_done": ["chunk_00.txt"]}


def save_state(st: dict) -> None:
    with STATE_LOCK:
        STATE.write_text(json.dumps(st, indent=1), encoding="utf-8")


def clean_count() -> int:
    """VT'de 0 motor (vt_label=benign) ve diskte APK'sı olan benign sayısı."""
    return len({r["sha256"] for r in read_csv(VT_LABELS)
                if r.get("klass") == "benign" and r.get("vt_label") == "benign"
                and (BENIGN_DIR / f"{r['sha256']}.apk").exists()})


def unlabeled_count() -> int:
    done = {r["sha256"] for r in read_csv(VT_LABELS)}
    return len({r["sha256"] for r in read_csv(META / "benign_downloads.csv")
                if r.get("status") == "ok" and r.get("sha256") and r["sha256"] not in done})


def should_stop(target: int) -> str | None:
    if STOP.exists():
        return "BENIGN_DURDUR dosyası var"
    n = clean_count()
    if n >= target:
        return f"hedefe ulaşıldı ({n} VT-temiz >= {target})"
    return None


# ---------------------------------------------------------------- APKPure
def apkpure_worker(args) -> None:
    st = load_state()
    chunks = sorted((META / "chunks").glob("chunk_*.txt"))
    for c in chunks:
        if c.name in st["apkpure_done"]:
            continue
        why = should_stop(args.hedef)
        if why:
            log(f"apkpure: yeni parti başlatılmıyor: {why}")
            break
        run_step(f"apkpure {c.name}", ["03_benign_download.py", str(c), "--workers", str(args.apkpure_workers)],
                 LOGDIR / "benign_dl_apkpure.log", timeout=4 * 3600)
        st = load_state()
        st["apkpure_done"].append(c.name)
        save_state(st)
    finished["apkpure"] = True
    log("apkpure: bitti")


# ---------------------------------------------------------------- F-Droid
def fdroid_candidates(n: int) -> list[dict]:
    """F-Droid dizininden aday listesi. Ölçüt: tek APK, ≤ 30 MB, yerel kod yok ya da x86/x86_64 var,
    son 2 yılda güncellenmiş; kategoriler arasında sırayla seçilir (çeşitlilik)."""
    if FD_CAND.exists():
        return read_csv(FD_CAND)
    log("fdroid: dizin indiriliyor (index-v1.jar)")
    r = requests.get(FD_INDEX, timeout=600)
    r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        idx = json.loads(z.read("index-v1.json"))
    have = {r["package"] for r in read_csv(META / "benign_downloads.csv") if r.get("status") == "ok"}
    cutoff = (time.time() - 2 * 365 * 86400) * 1000
    by_cat: dict[str, list] = {}
    for app in idx["apps"]:
        pkg = app["packageName"]
        vers = sorted(idx["packages"].get(pkg, []), key=lambda p: p.get("versionCode", 0), reverse=True)
        if not vers or pkg in have or app.get("lastUpdated", 0) < cutoff:
            continue
        p = vers[0]
        native = p.get("nativecode") or []
        if native and not ({"x86_64", "x86"} & set(native)):
            continue
        if p.get("size", 0) > 30 * 2**20 or p.get("hashType") != "sha256" or not p.get("apkName"):
            continue
        cat = (app.get("categories") or ["Other"])[0]
        by_cat.setdefault(cat, []).append({"package": pkg, "version": p.get("versionName", ""),
                                           "sha256": p["hash"].lower(), "size_mb": round(p["size"] / 2**20, 1),
                                           "category": cat, "added": app.get("added", 0),
                                           "apkName": p.get("apkName", "")})
    for v in by_cat.values():
        v.sort(key=lambda a: a["added"])  # köklü (eski eklenmiş) uygulamalar önce: VT'de bulunma olasılığı yüksek
    out = []
    while len(out) < n and any(by_cat.values()):
        for cat in sorted(by_cat):
            if by_cat[cat] and len(out) < n:
                out.append(by_cat[cat].pop(0))
    with open(FD_CAND, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    log(f"fdroid: {len(out)} aday yazıldı ({len(by_cat)} kategori) -> {FD_CAND.name}")
    return out


def vt_lookup(session: requests.Session, sha: str) -> dict | None:
    """Tek VT sorgusu (kilitli, 15,5 sn aralıklı). Günlük kota bittiyse None döner."""
    for attempt in range(3):
        try:
            with VT_LOCK:
                try:
                    r = session.get(f"https://www.virustotal.com/api/v3/files/{sha}", timeout=60)
                finally:
                    time.sleep(15.5)
        except requests.RequestException as e:
            log(f"fdroid: VT ağ hatası ({type(e).__name__}), 60 sn sonra tekrar")
            time.sleep(60)
            continue
        if r.status_code == 429:
            log("fdroid: VT 429 (dakika ya da gün kotası), 60 sn bekleniyor")
            time.sleep(60)
            continue
        if r.status_code == 404:
            return {"vt_label": "excluded", "status": "not_in_vt"}
        if not r.ok:
            return {"vt_label": "excluded", "status": f"http_{r.status_code}"}
        a = r.json()["data"]["attributes"]
        stt = a.get("last_analysis_stats", {})
        mal = int(stt.get("malicious", 0))
        ts = a.get("first_submission_date")
        fs = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else ""
        return {"klass": "benign", "malicious": mal, "suspicious": stt.get("suspicious", 0),
                "undetected": stt.get("undetected", 0), "first_submission": fs, "year": fs[:4],
                "vt_label": "benign" if mal == 0 else "excluded", "status": "ok"}
    return None


def fdroid_download(c: dict) -> str:
    """APK'yı f-droid.org/repo'dan doğrudan indirir ve SHA-256'sını dizindeki hash ile doğrular.
    apkeep 1.1.0 güncel F-Droid dizin imzasını doğrulayamıyor ("Could not verify F-Droid package index").
    Dizin HTTPS ile alındığı ve dosya dizindeki SHA-256 ile birebir eşleştiği için bütünlük korunur.
    Dönüş: ok | durum kodu."""
    import hashlib
    sha = c["sha256"]
    dst = BENIGN_DIR / f"{sha}.apk"
    row = {"package": c["package"], "version": c["version"], "source": "f-droid", "format": "apk", "n_splits": 0}
    status, err = "failed", ""
    for attempt in range(1, 4):
        try:
            r = requests.get(f"{FD_REPO}/{c['apkName']}", timeout=(30, 120))  # bağlantı / okuma zaman aşımı
            if r.status_code == 404:
                status, err = "no_file", "404"
                break
            r.raise_for_status()
            got = hashlib.sha256(r.content).hexdigest()
            if got != sha:
                status, err = "hash_mismatch", f"beklenen {sha[:12]} gelen {got[:12]}"
                break
            if not dst.exists():
                tmp = dst.with_suffix(".part")
                tmp.write_bytes(r.content)
                tmp.replace(dst)
            row.update(sha256=sha, size_mb=round(len(r.content) / 2**20, 1))
            status, err = "ok", ""
            break
        except (requests.RequestException, OSError) as e:
            status, err = "failed", repr(e)[-150:]
            time.sleep(30 * attempt)
    row.update(status=status, error=err, attempts=attempt)
    append_csv(META / "benign_downloads.csv", row, DL_FIELDS)
    with open(LOGDIR / "benign_dl_fdroid.log", "a", encoding="utf-8") as f:
        f.write(f"{datetime.now():%H:%M:%S} {c['package']}@{c['version']} {status} "
                f"{row.get('size_mb', '')}MB (deneme {attempt}) {err}\n")
    return status


def fdroid_worker(args) -> None:
    try:
        cands = fdroid_candidates(args.fdroid_aday)
    except Exception as e:  # noqa: BLE001
        log(f"fdroid: aday listesi alınamadı: {e!r}; F-Droid kolu kapanıyor")
        finished["fdroid"] = True
        return
    s = requests.Session()
    s.headers["x-apikey"] = env_key("VT_API_KEY")
    checked = {r["package"]: r for r in read_csv(FD_VT)}
    dl_ok = {r["package"] for r in read_csv(META / "benign_downloads.csv") if r.get("status") == "ok"}
    for c in cands:
        try:
            if _fdroid_one(c, s, checked, dl_ok, args) == "stop":
                break
        except Exception:  # noqa: BLE001
            import traceback
            log(f"fdroid {c.get('package')}: beklenmeyen hata, aday atlandı\n" + traceback.format_exc())
            time.sleep(30)
    finished["fdroid"] = True
    log("fdroid: bitti")


def _fdroid_one(c, s, checked, dl_ok, args) -> str | None:
    """Tek F-Droid adayı: VT ön sorgu (gerekirse) -> 0 motor ise indir. 'stop' dönerse kol durur."""
    why = should_stop(args.hedef)
    if why:
        log(f"fdroid: duruyor: {why}")
        return "stop"
    pkg = c["package"]
    if pkg in dl_ok:
        return None
    row = checked.get(pkg)
    if row is None or row.get("sha256") != c["sha256"]:  # sürüm değiştiyse yeniden sor
        res = None
        for _ in range(8):  # kota dolduysa en fazla 8 x 30 dk bekle
            res = vt_lookup(s, c["sha256"])
            if res is not None:
                break
            log("fdroid: VT kotası dolu görünüyor, 30 dk bekleniyor")
            time.sleep(1800)
        if res is None:
            return "stop"
        row = {"package": pkg, "version": c["version"], "sha256": c["sha256"], "klass": "benign", **res}
        append_csv(FD_VT, row, FD_VT_FIELDS)
        checked[pkg] = row
    if row.get("vt_label") != "benign":
        return None
    st = fdroid_download(c)
    log(f"fdroid {pkg}: {st}")
    if st == "ok":
        dl_ok.add(pkg)
    # Dosya dizindeki SHA ile doğrulandığı için VT ön sorgu sonucu vt_labels.csv'ye taşınır (tekrar sorgu yok).
    if st == "ok" and (BENIGN_DIR / f"{c['sha256']}.apk").exists() and \
            c["sha256"] not in {r["sha256"] for r in read_csv(VT_LABELS)}:
        append_csv(VT_LABELS, {k: row.get(k, "") for k in VT_FIELDS} | {"sha256": c["sha256"]}, VT_FIELDS)
    return None


# ---------------------------------------------------------------- etiket + kuyruk
def label_worker(args) -> None:
    while True:
        if STOP.exists():
            log("etiket: BENIGN_DURDUR görüldü, kapanıyor")
            return
        todo = unlabeled_count()
        if todo:
            with VT_LOCK:
                run_step(f"VT etiket ({todo} bekliyor)", ["04_vt_label.py", "benign"], LOGDIR / "benign_vt.log")
        run_step("kuyruğa ekle", ["05_benign_queue.py"], LOGDIR / "benign_vt.log")
        n = clean_count()
        log(f"durum: VT-temiz benign {n} / hedef {args.hedef}, etiket bekleyen {unlabeled_count()}")
        if all(finished.values()) and unlabeled_count() == 0:
            DONE.write_text(datetime.now().isoformat(timespec="seconds"), encoding="utf-8")
            log("BENIGN_BITTI yazıldı: indirme bitti, tüm APK'lar etiketlendi ve kuyruğa alındı")
            return
        time.sleep(180 if not all(finished.values()) else 600)


def _thread_excepthook(a) -> None:
    import traceback
    log(f"İŞ PARÇACIĞI ÇÖKTÜ ({a.thread.name if a.thread else '?'}):\n"
        + "".join(traceback.format_exception(a.exc_type, a.exc_value, a.exc_traceback)))


def main() -> None:
    threading.excepthook = _thread_excepthook
    ap = argparse.ArgumentParser()
    ap.add_argument("--hedef", type=int, default=320, help="VT-temiz benign hedefi (yedek payı dahil)")
    ap.add_argument("--apkpure-workers", type=int, default=1)
    ap.add_argument("--fdroid-aday", type=int, default=700)
    ap.add_argument("--no-apkpure", action="store_true")
    ap.add_argument("--no-fdroid", action="store_true")
    args = ap.parse_args()
    LOGDIR.mkdir(exist_ok=True)
    env_key("VT_API_KEY")  # yoksa burada durur; değer yazdırılmaz
    if DONE.exists():
        DONE.unlink()  # yeniden başlatıldıysa eski bitti işareti kalmasın
    log(f"=== benign_gece başladı (hedef {args.hedef}, şu an VT-temiz {clean_count()})")
    threads = []
    if args.no_apkpure:
        finished["apkpure"] = True
    else:
        threads.append(threading.Thread(target=apkpure_worker, args=(args,), name="apkpure", daemon=True))
    if args.no_fdroid:
        finished["fdroid"] = True
    else:
        threads.append(threading.Thread(target=fdroid_worker, args=(args,), name="fdroid", daemon=True))
    lt = threading.Thread(target=label_worker, args=(args,), name="etiket", daemon=True)
    for t in threads + [lt]:
        t.start()
    try:
        lt.join()
    except KeyboardInterrupt:
        log("Ctrl+C: kapanıyor (yarım kalan indirme sonraki çalıştırmada tekrar denenir)")
        return
    log("=== benign_gece bitti")


if __name__ == "__main__":
    main()
