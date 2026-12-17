"""VirusTotal ile etiketleme ve tarih bilgisi.

Her iki sınıf için de aynı kaynaktan iki bilgi alınır:
  - malicious : kaç motorun zararlı dediği (malware >= 5, benign == 0, arası dışlanır)
  - first_submission_date : zamana göre bölmede ORTAK zaman ekseni
    (DEX tarihi güvenilmez olduğu için kullanılmaz)

Ücretsiz API: dakikada 4, günde 500 istek. Betik kaldığı yerden devam eder;
günlük kota dolunca durur. İki kişi iki ayrı anahtarla farklı dosyalar çalıştırırsa
günde ~1000 örnek etiketlenir.

Kullanım:
  VT_API_KEY=... python 04_vt_label.py malware   # malware_downloads.csv'deki ok olanlar
  VT_API_KEY=... python 04_vt_label.py benign    # benign_downloads.csv'deki ok olanlar
"""
import sys
import time
from datetime import datetime, timezone

import requests

from common import META, append_csv, env_key, read_csv

OUT = META / "vt_labels.csv"
FIELDS = ["sha256", "klass", "malicious", "suspicious", "undetected",
          "first_submission", "year", "vt_label", "status"]
MAL_MIN = 5


def label(klass: str, malicious: int) -> str:
    if klass == "malware":
        return "malware" if malicious >= MAL_MIN else "excluded"
    return "benign" if malicious == 0 else "excluded"


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("malware", "benign"):
        raise SystemExit("Kullanım: python 04_vt_label.py malware|benign")
    klass = sys.argv[1]
    src = META / f"{klass}_downloads.csv"
    hashes = [r["sha256"] for r in read_csv(src) if r.get("status") == "ok" and r.get("sha256")]
    done = {r["sha256"] for r in read_csv(OUT)}
    todo = [h for h in hashes if h not in done]
    print(f"[i] {klass}: {len(hashes)} örnek, {len(todo)} etiketlenecek "
          f"(~{len(todo) * 15.5 / 60:.0f} dk)")

    s = requests.Session()
    s.headers["x-apikey"] = env_key("VT_API_KEY")

    for i, sha in enumerate(todo, 1):
        r = s.get(f"https://www.virustotal.com/api/v3/files/{sha}", timeout=60)
        if r.status_code == 429:
            print("[!] Kota doldu. Yarın tekrar çalıştır.")
            break
        if r.status_code == 404:
            append_csv(OUT, {"sha256": sha, "klass": klass, "vt_label": "excluded",
                             "status": "not_in_vt"}, FIELDS)
            print(f"[{i}/{len(todo)}] {sha[:12]} VT'de yok")
        elif r.ok:
            a = r.json()["data"]["attributes"]
            st = a.get("last_analysis_stats", {})
            mal = int(st.get("malicious", 0))
            ts = a.get("first_submission_date")
            fs = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else ""
            lab = label(klass, mal)
            append_csv(OUT, {"sha256": sha, "klass": klass, "malicious": mal,
                             "suspicious": st.get("suspicious", 0),
                             "undetected": st.get("undetected", 0),
                             "first_submission": fs, "year": fs[:4],
                             "vt_label": lab, "status": "ok"}, FIELDS)
            print(f"[{i}/{len(todo)}] {sha[:12]} mal={mal} {fs} -> {lab}")
        else:
            print(f"[{i}/{len(todo)}] {sha[:12]} HTTP {r.status_code}, atlandı")
        time.sleep(15.5)  # dakikada 4 istek


if __name__ == "__main__":
    main()
