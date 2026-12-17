"""v2 kuyruklarını ON_KAYIT.md §3–4'teki kurala göre üretir (random.Random(440)).

Çıktılar (repo kökü):
  queue_nisa.txt, queue_isil.txt   satır: sha256 (yorum satırları # ile)
  queue_v2_meta.csv                her kuyruk satırı için meta (sınıf, aile, kaynak, aşama, makine, rol)
Yalnız SHA-256 ve meta bilgi yazar; ikili dosya üretmez.
"""
import csv
import random
from collections import defaultdict
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
SEED = 440
D = ["D1", "D2", "D3", "D4", "D5"]


def largest_remainder(weights: dict, total: int) -> dict:
    s = sum(weights.values())
    raw = {k: total * v / s for k, v in weights.items()}
    out = {k: int(v) for k, v in raw.items()}
    rest = total - sum(out.values())
    for k in sorted(raw, key=lambda k: (-(raw[k] - out[k]), k))[:rest]:
        out[k] += 1
    return out


def load_universe() -> pd.DataFrame:
    a = pd.read_csv(ROOT / "results_ozellik" / "features_all.csv")
    ctrl = set((ROOT / "data" / "meta" / "controls.txt").read_text().split())
    a = a[a.label.notna() & ~a.sha256.isin(ctrl)].copy()
    bd = pd.read_csv(ROOT / "data" / "meta" / "benign_downloads.csv")
    bd = bd[bd.status == "ok"].drop_duplicates("sha256").set_index("sha256")
    a["cls"] = a.label.map({1: "malware", 0: "benign"})
    a["src"] = [("malwarebazaar" if l == 1 else
                 {"f-droid": "fdroid", "apk-pure": "apkpure"}[bd.loc[s, "source"]])
                for s, l in zip(a.sha256, a.label)]
    a["stratum"] = [f"mal:{f}" if l == 1 else f"ben:{src}" for f, l, src in zip(a.family, a.label, a.src)]
    a["allD0"] = (a[D].fillna(0).sum(axis=1) == 0) & (a.label == 1)
    return a.sort_values("sha256").reset_index(drop=True)


def select_stage1(a: pd.DataFrame, rng: random.Random) -> set:
    sel = set()
    m = a[a.label == 1]
    quota = largest_remainder(m.family.value_counts().to_dict(), 100)
    for fam, grp in m.groupby("family", sort=True):
        forced = sorted(grp[grp.allD0].sha256)
        sel.update(forced)
        rest = sorted(grp[~grp.allD0].sha256)
        k = max(0, quota.get(fam, 0) - len(forced))
        sel.update(rng.sample(rest, min(k, len(rest))))
    b = a[a.label == 0]
    bq = largest_remainder(b.src.value_counts().to_dict(), 100)
    for src, grp in b.groupby("src", sort=True):
        sel.update(rng.sample(sorted(grp.sha256), bq[src]))
    return sel


def assign(stage_df: pd.DataFrame, rng: random.Random, start: str) -> tuple[dict, str]:
    """Tabaka içi rastgele sıra + dönüşümlü atama; her tabaka bir öncekinin tersinden başlar."""
    host = {}
    nxt = start
    for st in sorted(stage_df.stratum.unique()):
        shas = sorted(stage_df[stage_df.stratum == st].sha256)
        rng.shuffle(shas)
        cur = nxt
        for s in shas:
            host[s] = cur
            cur = "isil" if cur == "nisa" else "nisa"
        nxt = cur  # son atamanın tersi
    return host, nxt


def interleave(items: list, rng: random.Random) -> list:
    """items: (sha, cls, stratum). Sınıf içinde tabakalar round-robin, sınıflar orana göre serpiştirilir."""
    by_cls = {}
    for cls in ("malware", "benign"):
        strata = defaultdict(list)
        for s, c, st in items:
            if c == cls:
                strata[st].append(s)
        order = sorted(strata)
        rng.shuffle(order)
        for st in order:
            rng.shuffle(strata[st])
        seq = []
        while any(strata[st] for st in order):
            for st in order:
                if strata[st]:
                    seq.append(strata[st].pop())
        by_cls[cls] = seq
    m, b = by_cls["malware"], by_cls["benign"]
    out, i, j = [], 0, 0
    n = len(m) + len(b)
    while i < len(m) or j < len(b):
        # malware payını (i+1)/len(m) ile benign payını (j+1)/len(b) karşılaştır: oranı koru
        if j >= len(b) or (i < len(m) and (i + 0.5) / max(len(m), 1) <= (j + 0.5) / max(len(b), 1)):
            out.append(m[i]); i += 1
        else:
            out.append(b[j]); j += 1
    assert len(out) == n
    return out


def main():
    rng = random.Random(SEED)
    a = load_universe()
    s1 = select_stage1(a, rng)
    a["stage"] = [1 if s in s1 else 2 for s in a.sha256]
    host = {}
    h1, nxt = assign(a[a.stage == 1], rng, "nisa")
    h2, _ = assign(a[a.stage == 2], rng, nxt)
    host.update(h1); host.update(h2)
    a["host"] = a.sha256.map(host)

    # Köprü kümesi: aşama 1'den 3 malware + 3 F-Droid benign
    s1df = a[a.stage == 1]
    bridge = (rng.sample(sorted(s1df[s1df.label == 1].sha256), 3)
              + rng.sample(sorted(s1df[(s1df.label == 0) & (s1df.src == "fdroid")].sha256), 3))
    ctrl = (ROOT / "data" / "meta" / "controls.txt").read_text().split()

    info = a.set_index("sha256")
    rows = []
    queues = {}
    for h in ("nisa", "isil"):
        q = []
        if h == "nisa":
            q += [(s, "control", 0) for s in ctrl]
        q += [(s, "bridge", 1) for s in bridge]
        for stage in (1, 2):
            sub = a[(a.stage == stage) & (a.host == h)]
            order = interleave(list(zip(sub.sha256, sub.cls, sub.stratum)), rng)
            q += [(s, "main", stage) for s in order]
        queues[h] = q
        for pos, (s, role, stage) in enumerate(q, 1):
            if role == "control":
                rows.append(dict(host=h, pos=pos, sha256=s, role=role, stage=0, cls="benign",
                                 family="", source="apkpure", stratum="control", v1_allD0=""))
            else:
                r = info.loc[s]
                rows.append(dict(host=h, pos=pos, sha256=s, role=role, stage=stage, cls=r.cls,
                                 family=r.family if r.label == 1 else "", source=r.src,
                                 stratum=r.stratum, v1_allD0=int(r.allD0)))
    for h, q in queues.items():
        (ROOT / f"queue_{h}.txt").write_text("\n".join(s for s, _, _ in q) + "\n", encoding="utf-8")
    pd.DataFrame(rows).to_csv(ROOT / "queue_v2_meta.csv", index=False)

    # Özet
    m = pd.DataFrame(rows)
    mm = m[m.role == "main"]
    print("aşama 1:", mm[mm.stage == 1].groupby("cls").size().to_dict(),
          " tüm-D0 malware:", int(mm[(mm.stage == 1)].v1_allD0.astype(int).sum()))
    print("aşama 2:", mm[mm.stage == 2].groupby("cls").size().to_dict())
    print(mm.groupby(["host", "stage", "cls"]).size().unstack().to_string())
    print("kaynak:", mm[mm.cls == "benign"].groupby(["host", "source"]).size().to_dict())
    print("köprü:", [s[:10] for s in bridge])
    print("kuyruk uzunluğu:", {h: len(q) for h, q in queues.items()})


if __name__ == "__main__":
    main()
