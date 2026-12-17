"""VT'den geçen (0 motor) benign SHA'ları kuyruk_A.txt / kuyruk_B.txt SONUNA ekler.

- Satır silmez, sırayı değiştirmez; zaten iki kuyruktan birinde olan SHA'yı tekrar eklemez.
- Yeni SHA'lar sırayla A, B, A, B ... dağıtılır (A ve B'nin toplam uzunluğu dengelenir).
- APK (ve varsa .splits klasörü) diskte yoksa eklenmez.
- Eklenenleri data/meta/benign_queue_log.csv'ye yazar.

Kullanım: python 05_benign_queue.py [--dry-run]
"""
import argparse
from datetime import datetime

from common import BENIGN_DIR, META, ROOT, append_csv, read_csv

QA, QB = ROOT / "kuyruk_A.txt", ROOT / "kuyruk_B.txt"


def lines(p):
    return [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip()] if p.exists() else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    in_queue = set(lines(QA)) | set(lines(QB))
    vt = [r["sha256"] for r in read_csv(META / "vt_labels.csv")
          if r.get("klass") == "benign" and r.get("vt_label") == "benign"]
    new = []
    for s in vt:
        if s not in in_queue and s not in new and (BENIGN_DIR / f"{s}.apk").exists():
            new.append(s)
    na, nb = len(lines(QA)), len(lines(QB))
    to_a, to_b = [], []
    for s in new:
        if na <= nb:
            to_a.append(s); na += 1
        else:
            to_b.append(s); nb += 1
    print(f"[i] VT benign {len(vt)}, kuyrukta olmayan {len(new)} -> A +{len(to_a)}, B +{len(to_b)}")
    if args.dry_run or not new:
        return
    for p, add in ((QA, to_a), (QB, to_b)):
        if not add:
            continue
        txt = p.read_text(encoding="utf-8") if p.exists() else ""
        sep = "" if (not txt or txt.endswith("\n")) else "\n"
        nl = "\r\n" if "\r\n" in txt else "\n"
        with open(p, "a", encoding="utf-8", newline="") as f:
            f.write(sep + nl.join(add) + nl)
    now = datetime.now().isoformat(timespec="seconds")
    for q, add in (("A", to_a), ("B", to_b)):
        for s in add:
            append_csv(META / "benign_queue_log.csv", {"sha256": s, "queue": q, "added": now},
                       ["sha256", "queue", "added"])


if __name__ == "__main__":
    main()
