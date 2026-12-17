# -*- coding: utf-8 -*-
"""N6 süre deneyi APK seçimi (seed 440).
Havuz: runs/ altında status=ok, ui_driver=monkey, kontrol olmayan malware ve benign koşular.
Her sınıftan 5 APK, random.Random(440).sample ile (sha sıralı listeden) seçilir.
Çıktı: data/meta/sure_deneyi_secim.csv, sure_A.txt, sure_B.txt (her emülatöre 5 APK: 3+2 / 2+3).
180 sn sonuçları mevcut runs/<sha> koşularından alınır; 60 ve 300 sn runs_sure/d060, runs_sure/d300'e yazılır.
"""
import os, json, csv, random, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "runs")
cf = os.path.join(ROOT, "data", "meta", "controls.txt")
ctrl = {l.strip().lower() for l in open(cf)} if os.path.exists(cf) else set()
pool = {"malware": [], "benign": []}
for d in sorted(os.listdir(R)):
    p = os.path.join(R, d, "meta.json")
    if d.startswith("_") or not os.path.exists(p): continue
    m = json.load(open(p, encoding="utf-8"))
    if m.get("status") == "ok" and m.get("ui_driver") == "monkey" and m.get("source") in pool and d.lower() not in ctrl:
        pool[m["source"]].append((d, m.get("package", "")))
rng = random.Random(440)
sel = {c: rng.sample(pool[c], 5) for c in ("malware", "benign")}
A = sel["malware"][:3] + sel["benign"][:2]
B = sel["malware"][3:] + sel["benign"][2:]
for name, L in (("sure_A.txt", A), ("sure_B.txt", B)):
    with open(os.path.join(ROOT, name), "w", newline="\r\n") as f:
        f.write("\n".join(s for s, _ in L) + "\n")
with open(os.path.join(ROOT, "data", "meta", "sure_deneyi_secim.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["sha256", "source", "package", "emulator_listesi", "havuz_boyutu"])
    for name, L in (("sure_A.txt", A), ("sure_B.txt", B)):
        for s, pk in L:
            c = "malware" if (s, pk) in sel["malware"] else "benign"
            w.writerow([s, c, pk, name, len(pool[c])])
print({c: len(v) for c, v in pool.items()}); print(open(os.path.join(ROOT, "data", "meta", "sure_deneyi_secim.csv")).read())
