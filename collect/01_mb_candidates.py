"""MalwareBazaar'dan Android malware ADAY listesi toplar (yalnızca üst veri, dosya indirmez).

Neden aile bazlı sorgu? `get_file_type=apk` yalnızca en son 1000 örneği döndürür,
bu da birkaç aylık bir dönemi kapsar. Zamana göre bölme için yıllara yayılmış
örnek gerekir; aile (signature) ve etiket sorguları daha eskiye uzanır.

Çıktı: data/meta/malware_candidates.csv
Kullanım: MB_AUTH_KEY=... python 01_mb_candidates.py
"""
import time
from collections import Counter

import requests

from common import META, append_csv, env_key, read_csv

API = "https://mb-api.abuse.ch/api/v1/"
OUT = META / "malware_candidates.csv"
FIELDS = ["sha256", "first_seen", "year", "signature", "tags", "file_size", "source_query"]

# Bilinen Android aileleri. MalwareBazaar'da bulunmayanlar "no_results" döner, sorun değil.
SIGNATURES = [
    "SpyNote", "Hydra", "Anatsa", "Cerberus", "Alien", "ERMAC", "Hook", "Octo",
    "SharkBot", "TeaBot", "FluBot", "Joker", "AhMyth", "IRATA", "Coper", "Xenomorph",
    "BianLian", "GoldDigger", "Vultur", "Godfather", "Brata", "CraxsRAT", "SpyMax",
    "Rafel", "Medusa", "Chameleon", "Anubis", "Hqwar", "Harly", "Triada",
]
TAGS = ["apk", "android"]


def query(session: requests.Session, data: dict) -> list[dict]:
    r = session.post(API, data=data, timeout=60)
    r.raise_for_status()
    js = r.json()
    status = js.get("query_status")
    if status != "ok":
        print(f"    -> {status}")
        return []
    return js.get("data") or []


def main() -> None:
    key = env_key("MB_AUTH_KEY")
    s = requests.Session()
    s.headers["Auth-Key"] = key

    seen = {r["sha256"] for r in read_csv(OUT)}
    print(f"[i] Mevcut aday sayısı: {len(seen)}")

    jobs = [("get_file_type", {"query": "get_file_type", "file_type": "apk", "limit": 1000})]
    jobs += [(f"sig:{x}", {"query": "get_siginfo", "signature": x, "limit": 1000}) for x in SIGNATURES]
    jobs += [(f"tag:{x}", {"query": "get_taginfo", "tag": x, "limit": 1000}) for x in TAGS]

    added = 0
    for name, payload in jobs:
        print(f"[*] {name}")
        try:
            rows = query(s, payload)
        except requests.RequestException as e:
            print(f"    -> hata: {e}")
            continue
        for d in rows:
            if (d.get("file_type") or "").lower() != "apk":
                continue
            sha = d.get("sha256_hash")
            if not sha or sha in seen:
                continue
            seen.add(sha)
            fs = d.get("first_seen") or ""
            append_csv(OUT, {
                "sha256": sha,
                "first_seen": fs,
                "year": fs[:4],
                "signature": d.get("signature") or "",
                "tags": ";".join(d.get("tags") or []),
                "file_size": d.get("file_size") or "",
                "source_query": name,
            }, FIELDS)
            added += 1
        time.sleep(1.5)  # adil kullanım

    rows = read_csv(OUT)
    print(f"\n[+] {added} yeni aday eklendi, toplam {len(rows)}")
    print("[i] Yıllara göre dağılım:")
    for y, n in sorted(Counter(r["year"] for r in rows).items()):
        print(f"    {y}: {n}")


if __name__ == "__main__":
    main()
