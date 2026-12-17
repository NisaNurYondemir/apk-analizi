"""Seçilen malware örneklerini MalwareBazaar'dan indirir.

GÜVENLİK: Dosyalar AES şifreli zip olarak (parola: infected) SAKLANIR ve AÇILMAZ.
Statik analiz APK'yı zip içinden belleğe okuyarak yapılır. APK yalnızca
izole analiz VM'ine/emülatöre kurulurken çıkarılır.

Girdi : data/meta/malware_candidates.csv (veya --list ile bir sha256 listesi)
Çıktı : data/malware_zips/<sha256>.zip, data/meta/malware_downloads.csv
Kullanım: MB_AUTH_KEY=... python 02_mb_download.py --per-year 120
"""
import argparse
import io
import random
import time
from collections import defaultdict

import pyzipper
import requests

from common import MALWARE_DIR, META, append_csv, env_key, read_csv, sha256_bytes

API = "https://mb-api.abuse.ch/api/v1/"
LOG = META / "malware_downloads.csv"
FIELDS = ["sha256", "status", "zip_bytes"]


def pick(candidates: list[dict], per_year: int, years: set[str], seed: int) -> list[str]:
    """Her yıldan en fazla per_year örnek seçer; aileleri dengelemek için yuvarlak usulü seçim yapar."""
    rng = random.Random(seed)
    by_year: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for c in candidates:
        if c["year"] in years:
            by_year[c["year"]][c["signature"] or "unknown"].append(c["sha256"])
    chosen = []
    for y, fams in sorted(by_year.items()):
        pools = [rng.sample(v, len(v)) for v in fams.values()]
        out: list[str] = []
        while len(out) < per_year and any(pools):
            for p in pools:
                if p and len(out) < per_year:
                    out.append(p.pop())
        print(f"    {y}: {len(out)} seçildi ({len(fams)} aile)")
        chosen += out
    return chosen


def verify(blob: bytes, sha: str) -> bool:
    """Zip'in içindeki dosyanın hash'ini diske çıkarmadan doğrular."""
    with pyzipper.AESZipFile(io.BytesIO(blob)) as z:
        z.setpassword(b"infected")
        names = z.namelist()
        return len(names) == 1 and sha256_bytes(z.read(names[0])) == sha


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-year", type=int, default=120)
    ap.add_argument("--years", default="2022,2023,2024,2025,2026")
    ap.add_argument("--list", help="Seçim yerine kullanılacak sha256 listesi (satır başına bir tane)")
    ap.add_argument("--seed", type=int, default=440)
    args = ap.parse_args()

    s = requests.Session()
    s.headers["Auth-Key"] = env_key("MB_AUTH_KEY")

    if args.list:
        targets = [l.strip() for l in open(args.list) if l.strip()]
    else:
        print("[*] Seçim yapılıyor")
        targets = pick(read_csv(META / "malware_candidates.csv"), args.per_year,
                       set(args.years.split(",")), args.seed)

    done = {r["sha256"] for r in read_csv(LOG) if r["status"] == "ok"}
    todo = [t for t in targets if t not in done]
    print(f"[i] {len(targets)} hedef, {len(done)} zaten indirilmiş, {len(todo)} kaldı")

    for i, sha in enumerate(todo, 1):
        try:
            r = s.post(API, data={"query": "get_file", "sha256_hash": sha}, timeout=120)
            r.raise_for_status()
        except requests.RequestException as e:
            print(f"[{i}/{len(todo)}] {sha[:12]} ağ hatası: {e}")
            time.sleep(10)
            continue
        if r.headers.get("content-type", "").startswith("application/json"):
            status = r.json().get("query_status", "unknown")
            print(f"[{i}/{len(todo)}] {sha[:12]} -> {status}")
            append_csv(LOG, {"sha256": sha, "status": status, "zip_bytes": 0}, FIELDS)
            if status in ("daily_limit_reached", "rate_limit"):  # olası limit yanıtları
                print("[!] Limit doldu, yarın tekrar çalıştır (kaldığı yerden devam eder).")
                break
            continue
        ok = verify(r.content, sha)
        if ok:
            (MALWARE_DIR / f"{sha}.zip").write_bytes(r.content)
        append_csv(LOG, {"sha256": sha, "status": "ok" if ok else "hash_mismatch",
                         "zip_bytes": len(r.content)}, FIELDS)
        print(f"[{i}/{len(todo)}] {sha[:12]} {'ok' if ok else 'HASH UYUŞMADI'}")
        time.sleep(1.0)


if __name__ == "__main__":
    main()
