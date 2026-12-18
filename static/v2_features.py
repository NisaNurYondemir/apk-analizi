"""v2 koşularından D1–D5'i iki kuralla hesaplar (ON_KAYIT.md §5).

  --mode b : v1 ölçüm kuralları. Bellek = strings_t*.json (ilk 3000 eşleşme, v1 biçimi);
             D2 = yalnız Frida dosya olayları. dyn_features.compute_row aynen kullanılır.
  --mode a : v2 yöntemi. Bellek = ilk 3000 snippet ∪ tüm eşleşmelerin benzersiz URL belirteçleri
             (strings_all_t*.json); D2 = Frida ∪ veri dizini farkı (datadir_code_start/end).

Sabit tutulanlar (ON_KAYIT §2): whitelist.json, v1 kontrol tabanı (results_ozellik/d3_baseline.csv,
memory_baseline.json) ve v1'in yaygın bellek alanları (mem_domain_prevalence.csv). Bunlar v2 verisinden
YENİDEN hesaplanmaz. Kesik host tespiti için "bilinen host" kümesi = v1 ∪ bu koşuların host'ları
(etiketsiz, v1'deki yöntemle aynı).

Kullanım:
  python static\\v2_features.py --mode b --out results_v2\\b
  python static\\v2_features.py --mode a --out results_v2\\a [--runs runs_v2] [--shas liste.txt]
"""
import argparse
import json
import os
import sys

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import dyn_features as DF                      # noqa: E402
from load_runs import load_runs               # noqa: E402

V1_RES = os.path.join(ROOT, "results_ozellik")


def frozen_bases():
    d3 = pd.read_csv(os.path.join(V1_RES, "d3_baseline.csv"))
    base = {(r.perm, int(r.size_kb), r.kind): int(r.count_per_process) for r in d3.itertuples()}
    mem = json.load(open(os.path.join(V1_RES, "memory_baseline.json"), encoding="utf-8"))
    mem_base = {k: set(v) for k, v in mem.items()}
    prev = pd.read_csv(os.path.join(V1_RES, "mem_domain_prevalence.csv"))
    mem_base["ubiquitous"] = set(prev[prev.ubiquitous_excluded.astype(bool)].domain)
    return base, mem_base


def memory_net_a(r):
    """v2(a): v1 snippet'leri + strings_all_t*.json belirteçleri."""
    allns, per = DF.memory_net(r)
    for lab in DF.SNAPS:
        js = DF.read_json(os.path.join(r["run_dir"], f"strings_all_{lab}.json"), None)
        if not isinstance(js, dict):
            continue
        if per.get(lab) is None:
            per[lab] = DF.NetStrings()
        for t in js.get("tokens") or []:
            if isinstance(t, str):
                per[lab].feed(t)
                allns.feed(t)
    return allns, per


def read_datadir(run_dir, label):
    p = os.path.join(run_dir, f"datadir_code_{label}.txt")
    if not os.path.exists(p):
        return None
    out = {}
    for line in open(p, encoding="utf-8", errors="replace"):
        bits = line.strip().split(None, 2)
        if len(bits) == 3 and len(bits[0]) == 64:
            out[bits[2]] = bits[0]
    return out


def d2_datadir(r, s_code_hash):
    start, end = read_datadir(r["run_dir"], "start"), read_datadir(r["run_dir"], "end")
    if start is None or end is None:
        return None, []
    start_h = set(start.values())
    new = sorted(p for p, h in end.items() if h not in start_h and h not in s_code_hash)
    return len(new), new


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["a", "b"], required=True)
    ap.add_argument("--runs", default="runs_v2")
    ap.add_argument("--out", required=True)
    ap.add_argument("--shas", help="yalnız bu SHA'lar (satır başına bir)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    wl = DF.Whitelist(os.path.join(HERE, "whitelist.json"))
    base, mem_base = frozen_bases()
    df, excl = load_runs(ROOT, include_controls=True, runs_name=a.runs)
    if a.shas:
        keep = {l.strip().lower() for l in open(a.shas) if l.strip()}
        df = df[df.sha256.isin(keep)]
    v1_all_hosts = set()
    # v1'in bilinen host kümesi: v1 strings dosyalarını yeniden okumak yerine v1 D1 listelerinden değil,
    # v1 koşularının bellek host'larından — maliyetli olduğu için önbellek dosyası kullanılır.
    cache = os.path.join(V1_RES, "_v1_all_hosts.json")
    if os.path.exists(cache):
        v1_all_hosts = set(json.load(open(cache, encoding="utf-8")))
    else:
        v1df, _ = load_runs(ROOT, include_controls=False)
        for _, r in v1df.iterrows():
            v1_all_hosts |= DF.memory_net(r)[0].hosts
        json.dump(sorted(v1_all_hosts), open(cache, "w", encoding="utf-8"))
    DF.MEM_CACHE.clear()
    hosts = set(v1_all_hosts)
    for _, r in df.iterrows():
        mn = memory_net_a(r) if a.mode == "a" else DF.memory_net(r)
        DF.MEM_CACHE[r["sha256"]] = mn
        hosts |= mn[0].hosts
    mem_base["all_hosts"] = hosts
    rows, nets = [], []
    for _, r in df.iterrows():
        d, _n = DF.compute_row(r, wl, base, mem_base)
        nets.append(_n)
        d["mode"] = a.mode
        if a.mode == "a":
            st = DF.read_json(r.get("static_json"), None)
            s_code_hash = {c["sha256"] for c in ((st or {}).get("files", {}).get("code_files", []))}
            n, new = d2_datadir(r, s_code_hash)
            d["D2_frida"] = d.get("D2")
            d["D2_datadir"] = n
            frida_paths = set(filter(None, (d.get("D2_list") or "").split(";")))
            extra = [p for p in new if p not in frida_paths]
            if d.get("D2") is not None and n is not None:
                d["D2"] = d["D2"] + len(extra)
            d["D2_datadir_list"] = ";".join(new)[:2000]
        rows.append(d)
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(a.out, "features_D.csv"), index=False)
    pd.DataFrame(nets).to_csv(os.path.join(a.out, "features_net.csv"), index=False)
    rc = [c for c in ("sha256", "label", "group", "family", "first_submission", "observed_s", "n_errors",
                      "scan_capped_any", "source") if c in df.columns]
    df[rc].to_csv(os.path.join(a.out, "runs_table.csv"), index=False)
    pd.DataFrame(excl).to_csv(os.path.join(a.out, "excluded.csv"), index=False)
    print(f"mode {a.mode}: {len(out)} koşu, {len(excl)} dışlanan -> {a.out}")


if __name__ == "__main__":
    main()
