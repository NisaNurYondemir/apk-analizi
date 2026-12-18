"""v2 analizleri. Önceden kayıtlı olanlar ON_KAYIT.md §6–§7 tanımıyla; diğerleri "sonradan eklendi" etiketli.

Girdi: results_ozellik/ (v1, donmuş), results_v2/{a,b}/ (v2_features.py çıktısı), results_v2/kopru_isil_{a,b}/,
runs_v2/*/meta.json (durum, host, tetikleyiciler), queue_v2_meta.csv (aşama, sınıf, aile).
Çıktı: results_v2/analiz/*.csv ve OZET.md

  python static\\v2_analiz.py            # hepsi
  python static\\v2_analiz.py --no-ml    # ML'siz (hızlı deneme)
"""
import argparse
import json
import re
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "static"))
import run_all_analysis as RA  # noqa: E402

V1 = ROOT / "results_ozellik"
V2 = ROOT / "results_v2"
OUT = V2 / "analiz"
DK = ["D1", "D2", "D3", "D4", "D5"]
D14 = ["D1", "D1_ratio", "D1_net", "D1_mem", "D1_ip_nodns", "D2", "D3", "D3_growth", "D3_kb_t170",
       "D4", "D4_ratio", "D4_urls", "D4_ips", "D5"]
CLS = {1: "malware", 0: "benign"}
md_lines = []


def mdtable(piv):
    cols = [" ".join(str(x) for x in (c if isinstance(c, tuple) else (c,))) for c in piv.columns]
    lines = ["| küme | " + " | ".join(cols) + " |", "|---" * (len(cols) + 1) + "|"]
    for i, row in piv.iterrows():
        lines.append(f"| {i} | " + " | ".join("" if pd.isna(v) else f"{v:.3f}" for v in row.values) + " |")
    return "\n".join(lines)


def md(s=""):
    md_lines.append(s)
    print(s, flush=True)


def holm(p):
    p = np.asarray(p, float)
    out = np.full(len(p), np.nan)
    ok = ~np.isnan(p)
    idx = np.argsort(p[ok])
    m = ok.sum()
    adj = np.minimum(1, np.maximum.accumulate((m - np.arange(m)) * p[ok][idx]))
    tmp = np.empty(m)
    tmp[idx] = adj
    out[ok] = tmp
    return out


def mcnemar(x, y):
    """kesin McNemar: x,y bool dizileri (eşli). (b01: x0→y1, b10: x1→y0, p)"""
    b01 = int((~x & y).sum())
    b10 = int((x & ~y).sum())
    n = b01 + b10
    p = stats.binomtest(min(b01, b10), n, 0.5).pvalue if n else 1.0
    return b01, b10, p


def wilcoxon_rb(x, y):
    """eşli Wilcoxon (y − x), sıfır farklar atılır; rank-biserial r = (W+ − W−)/(W+ + W−)."""
    d = (np.asarray(y, float) - np.asarray(x, float))
    d = d[~np.isnan(d)]
    d = d[d != 0]
    n = len(d)
    if n == 0:
        return 0, np.nan, np.nan, np.nan
    r = stats.rankdata(np.abs(d))
    wp, wm = r[d > 0].sum(), r[d < 0].sum()
    p = stats.wilcoxon(d, zero_method="wilcox").pvalue if n >= 1 else np.nan
    return n, wp, (wp - wm) / (wp + wm), p


def anyD(df):
    return (df[DK].fillna(0) > 0).any(axis=1).values


def load_meta():
    rows = []
    for p in (ROOT / "runs_v2").glob("*/meta.json"):
        m = json.loads(p.read_text(encoding="utf-8"))
        rows.append({"sha256": m["sha256"], "status": m.get("status"), "host": m.get("host_id"),
                     "observed_s": m.get("observed_s"), "ui_driver": (m.get("ui_driver") or {}).get("mode")
                     if isinstance(m.get("ui_driver"), dict) else m.get("ui_driver"),
                     "fg_ratio": (m.get("foreground") or {}).get("ratio"),
                     "relaunches": (m.get("foreground") or {}).get("relaunches"),
                     "port_block_total": m.get("port_block_total"),
                     "triggers": m.get("triggers") or {}, "dir": str(p.parent)})
    return pd.DataFrame(rows).set_index("sha256")


# ============================================================ veri
def prepare():
    q = pd.read_csv(ROOT / "queue_v2_meta.csv")
    q = q[q.role != "control"].drop_duplicates("sha256").set_index("sha256")
    v1 = pd.read_csv(V1 / "features_D.csv").drop_duplicates("sha256").set_index("sha256")
    a = pd.read_csv(V2 / "a" / "features_D.csv").drop_duplicates("sha256").set_index("sha256")
    b = pd.read_csv(V2 / "b" / "features_D.csv").drop_duplicates("sha256").set_index("sha256")
    meta = load_meta()
    return q, v1, a, b, meta


# ============================================================ §7 makine etkisi
def machine_effect(q, v1, a, b, meta, S1):
    md("## 1. Makine etkisi kontrolü (ON_KAYIT §7, önceden kayıtlı)")
    md()
    kb = pd.read_csv(V2 / "kopru_isil_b" / "features_D.csv").set_index("sha256")
    br = [s for s in kb.index if s in b.index]
    rows = []
    for s in br:
        for d in DK:
            rows.append({"sha256": s[:10], "cls": q.loc[s, "cls"], "D": d, "nisa": b.loc[s, d], "isil": kb.loc[s, d]})
    bt = pd.DataFrame(rows)
    bt.to_csv(OUT / "makine_kopru.csv", index=False)
    md(f"**Köprü kümesi** ({len(br)} APK × 2 makine, v2(b)). Her D için iki makinede eşit değer oranı:")
    md()
    md("| D | eşit | Nisa ort. | Işıl ort. | any>0 Nisa | any>0 Işıl |")
    md("|---|---|---|---|---|---|")
    for d in DK:
        t = bt[bt.D == d]
        eq = (t.nisa.fillna(-1) == t.isil.fillna(-1)).mean()
        md(f"| {d} | {eq:.0%} | {t.nisa.mean():.1f} | {t.isil.mean():.1f} | {(t.nisa > 0).sum()}/{len(t)} | {(t.isil > 0).sum()}/{len(t)} |")
    md()
    md("**Aşama 1, Δ(v2(b) − v1) host'a göre** (sınıf içinde, Mann-Whitney U):")
    md()
    md("| sınıf | D | n Nisa | n Işıl | medyan Δ Nisa | medyan Δ Işıl | p |")
    md("|---|---|---|---|---|---|---|")
    rows, sig = [], False
    for c in ("malware", "benign"):
        ss = [s for s in S1 if q.loc[s, "cls"] == c]
        h = meta.loc[ss, "host"]
        for d in DK:
            delta = (b.loc[ss, d] - v1.loc[ss, d])
            xn, xi = delta[h == "nisa"].dropna(), delta[h == "isil"].dropna()
            p = stats.mannwhitneyu(xn, xi).pvalue if len(xn) and len(xi) else np.nan
            sig |= bool(p < 0.05)
            rows.append({"cls": c, "D": d, "n_nisa": len(xn), "n_isil": len(xi), "med_nisa": xn.median(),
                         "med_isil": xi.median(), "p": p})
            md(f"| {c} | {d} | {len(xn)} | {len(xi)} | {xn.median():.1f} | {xi.median():.1f} | {p:.3f} |")
        an = anyD(b.loc[ss])
        hn, hi = an[(h == "nisa").values], an[(h == "isil").values]
        _, pf = stats.fisher_exact([[hn.sum(), len(hn) - hn.sum()], [hi.sum(), len(hi) - hi.sum()]])
        sig |= bool(pf < 0.05)
        rows.append({"cls": c, "D": "any>0 (v2b)", "n_nisa": len(hn), "n_isil": len(hi),
                     "med_nisa": hn.mean(), "med_isil": hi.mean(), "p": pf})
        md(f"| {c} | any-D>0 oranı (v2b) | {len(hn)} | {len(hi)} | {hn.mean():.0%} | {hi.mean():.0%} | {pf:.3f} (Fisher) |")
    pd.DataFrame(rows).to_csv(OUT / "makine_host.csv", index=False)
    md()
    md(f"Makine etkisi p<0,05 olan test var mı: **{'EVET — birincil sonuçlar host’a göre de verildi' if sig else 'hayır'}**. "
       "Bu testler düzeltmesiz; tarama amaçlı.")
    md()
    return sig


# ============================================================ §6.1–6.4
def paired(q, v1, a, b, meta, S1, by_host=False):
    md("## 2. Aşama 1 eşli karşılaştırma (ON_KAYIT §6.1–6.4, önceden kayıtlı)")
    md()
    md("Tetikleme etkisi = v2(b) − v1; ölçüm etkisi = v2(a) − v2(b).")
    md()
    res = {}
    md("### 2.1 En az bir D>0 oranı (kesin McNemar)")
    md()
    md("| sınıf | n | v1 | v2(b) | v2(a) | v1→v2(b) 0→1 / 1→0, p | v2(b)→v2(a) 0→1 / 1→0, p |")
    md("|---|---|---|---|---|---|---|")
    for c in ("malware", "benign"):
        ss = [s for s in S1 if q.loc[s, "cls"] == c]
        x, y, z = anyD(v1.loc[ss]), anyD(b.loc[ss]), anyD(a.loc[ss])
        m1, m2 = mcnemar(x, y), mcnemar(y, z)
        res[c] = {"n": len(ss), "v1": x.mean(), "v2b": y.mean(), "v2a": z.mean(), "mc_trig": m1, "mc_meas": m2}
        md(f"| {c} | {len(ss)} | {x.mean():.1%} | {y.mean():.1%} | {z.mean():.1%} | "
           f"{m1[0]}/{m1[1]}, p={m1[2]:.3g} | {m2[0]}/{m2[1]}, p={m2[2]:.3g} |")
    md()
    md("### 2.2 Her D'nin dağılımı")
    md()
    rows = []
    md("| sınıf | D | v1 medyan [IQR], %>0, ort. | v2(b) | v2(a) |")
    md("|---|---|---|---|---|")
    for c in ("malware", "benign"):
        ss = [s for s in S1 if q.loc[s, "cls"] == c]
        for d in DK:
            cells = []
            for name, df in (("v1", v1), ("v2b", b), ("v2a", a)):
                v = df.loc[ss, d].astype(float).dropna()
                q1, q3 = v.quantile([.25, .75])
                rows.append({"cls": c, "D": d, "set": name, "n": len(v), "median": v.median(), "q1": q1, "q3": q3,
                             "pct_gt0": (v > 0).mean(), "mean": v.mean()})
                cells.append(f"{v.median():g} [{q1:g}–{q3:g}], {(v > 0).mean():.0%}, {v.mean():.1f}")
            md(f"| {c} | {d} | " + " | ".join(cells) + " |")
    pd.DataFrame(rows).to_csv(OUT / "D_dagilim.csv", index=False)
    md()
    md("### 2.3 Ağ alanı görülen APK oranı (`n_dyn_domains_net > 0`, kesin McNemar)")
    md()
    md("| sınıf | n | v1 | v2(b) | 0→1 / 1→0, p |")
    md("|---|---|---|---|---|")
    for c in ("malware", "benign"):
        ss = [s for s in S1 if q.loc[s, "cls"] == c]
        x = (v1.loc[ss, "n_dyn_domains_net"].fillna(0) > 0).values
        y = (b.loc[ss, "n_dyn_domains_net"].fillna(0) > 0).values
        m = mcnemar(x, y)
        res[c]["net"] = (x.mean(), y.mean(), m)
        md(f"| {c} | {len(ss)} | {x.mean():.1%} | {y.mean():.1%} | {m[0]}/{m[1]}, p={m[2]:.3g} |")
    md()
    md("### 2.4 Wilcoxon işaretli sıra (eşli), rank-biserial r, Holm (aile = 5 D × 2 sınıf)")
    md()
    rows = []
    for fam, (X, Y) in (("tetikleme v2(b)−v1", (v1, b)), ("ölçüm v2(a)−v2(b)", (b, a))):
        for c in ("malware", "benign"):
            ss = [s for s in S1 if q.loc[s, "cls"] == c]
            for d in DK:
                n, wp, r, p = wilcoxon_rb(X.loc[ss, d], Y.loc[ss, d])
                rows.append({"aile": fam, "cls": c, "D": d, "n_nonzero": n, "W_plus": wp, "r_rb": r, "p": p})
    w = pd.DataFrame(rows)
    w["p_holm"] = np.nan
    for fam in w.aile.unique():
        i = w.aile == fam
        w.loc[i, "p_holm"] = holm(w.loc[i, "p"].values)
    w.to_csv(OUT / "wilcoxon.csv", index=False)
    md("| aile | sınıf | D | sıfır olmayan n | r | p | p (Holm) |")
    md("|---|---|---|---|---|---|---|")
    for t in w.itertuples():
        md(f"| {t.aile} | {t.cls} | {t.D} | {t.n_nonzero} | {t.r_rb:+.2f} | {t.p:.3g} | {t.p_holm:.3g} |")
    md()
    md("**Sınıf farkı:** Δ(v2(b) − v1) malware vs benign, Mann-Whitney U; olasılık üstünlüğü = P(Δ_malware > Δ_benign) + ½P(eşit).")
    md()
    md("| D | medyan Δ malware | medyan Δ benign | PS | p |")
    md("|---|---|---|---|---|")
    rows = []
    for d in DK:
        dm = (b.loc[[s for s in S1 if q.loc[s, 'cls'] == 'malware'], d] - v1.loc[[s for s in S1 if q.loc[s, 'cls'] == 'malware'], d]).dropna()
        db = (b.loc[[s for s in S1 if q.loc[s, 'cls'] == 'benign'], d] - v1.loc[[s for s in S1 if q.loc[s, 'cls'] == 'benign'], d]).dropna()
        u = stats.mannwhitneyu(dm, db)
        ps = u.statistic / (len(dm) * len(db))
        rows.append({"D": d, "med_mal": dm.median(), "med_ben": db.median(), "PS": ps, "p": u.pvalue})
        md(f"| {d} | {dm.median():g} | {db.median():g} | {ps:.2f} | {u.pvalue:.3g} |")
    pd.DataFrame(rows).to_csv(OUT / "sinif_farki_delta.csv", index=False)
    md()
    return res, w


# ============================================================ §6.5 AUC
def oof_auc(X, y, groups):
    from sklearn.metrics import roc_auc_score
    _, _, oof = RA.run_cv(X, y, groups, "RF", RA.SEEDS)
    p = oof.groupby("idx").proba.mean().sort_index().values
    return p, roc_auc_score(y, p)


def auc_analysis(q, v1, a, b, S1):
    from sklearn.metrics import roc_auc_score
    md("## 3. Yalnız-D ROC-AUC, aşama 1 eş kümesi (ON_KAYIT §6.5, önceden kayıtlı)")
    md()
    ss = list(S1)
    y = (q.loc[ss, "cls"] == "malware").astype(int).values
    groups = v1.loc[ss, "group"].values
    P = {}
    for name, df in (("v1", v1), ("v2b", b), ("v2a", a)):
        X = df.loc[ss, D14].apply(pd.to_numeric, errors="coerce").reset_index(drop=True)
        P[name], auc = oof_auc(X, y, groups)
    rng = np.random.default_rng(440)
    i1, i0 = np.where(y == 1)[0], np.where(y == 0)[0]
    boot = {k: [] for k in ("v1", "v2b", "v2a", "d_b_v1", "d_a_b")}
    for _ in range(2000):
        idx = np.concatenate([rng.choice(i1, len(i1)), rng.choice(i0, len(i0))])
        A = {k: roc_auc_score(y[idx], P[k][idx]) for k in ("v1", "v2b", "v2a")}
        for k in A:
            boot[k].append(A[k])
        boot["d_b_v1"].append(A["v2b"] - A["v1"])
        boot["d_a_b"].append(A["v2a"] - A["v2b"])
    ci = {k: np.percentile(v, [2.5, 97.5]) for k, v in boot.items()}
    pt = {k: roc_auc_score(y, P[k]) for k in ("v1", "v2b", "v2a")}
    pt["d_b_v1"], pt["d_a_b"] = pt["v2b"] - pt["v1"], pt["v2a"] - pt["v2b"]
    md(f"n = {len(ss)} (malware {y.sum()}, benign {len(y) - y.sum()}); RF, StratifiedGroupKFold 5 × 5 seed, OOF ortalaması; "
       "%95 GA tabakalı bootstrap 2000 (seed 440).")
    md()
    md("| | AUC | %95 GA |")
    md("|---|---|---|")
    lab = {"v1": "v1", "v2b": "v2(b)", "v2a": "v2(a) (ikincil)", "d_b_v1": "**fark v2(b) − v1**", "d_a_b": "fark v2(a) − v2(b)"}
    for k in lab:
        md(f"| {lab[k]} | {pt[k]:+.3f} | [{ci[k][0]:+.3f}, {ci[k][1]:+.3f}] |" if k.startswith("d_")
           else f"| {lab[k]} | {pt[k]:.3f} | [{ci[k][0]:.3f}, {ci[k][1]:.3f}] |")
    pd.DataFrame([{"k": k, "auc": pt[k], "lo": ci[k][0], "hi": ci[k][1]} for k in pt]).to_csv(OUT / "auc_D_only.csv", index=False)
    md()
    return pt, ci


# ============================================================ §6.6–6.7
def exclusions(q, v1, meta):
    md("## 4. Dışlananlar ve hayatta kalan yanlılığı (ON_KAYIT §6.6, önceden kayıtlı)")
    md()
    s1 = [s for s in q.index if q.loc[s, "stage"] == 1 and s in v1.index]
    st = meta.reindex(s1).status.fillna("koşmadı")
    t = pd.DataFrame({"cls": q.loc[s1, "cls"], "family": q.loc[s1, "family"].fillna(q.loc[s1, "source"]), "status": st.values})
    t[t.status != "ok"].to_csv(OUT / "dislananlar.csv")
    md("| sınıf | v1-ok | v2 ok | v2 partial | v2 failed | koşmadı |")
    md("|---|---|---|---|---|---|")
    tab = []
    for c in ("malware", "benign"):
        u = t[t.cls == c].status.value_counts()
        tab.append([u.get("ok", 0), len(t[t.cls == c]) - u.get("ok", 0)])
        md(f"| {c} | {len(t[t.cls == c])} | {u.get('ok', 0)} | {u.get('partial', 0)} | {u.get('failed', 0)} | {u.get('koşmadı', 0)} |")
    _, p = stats.fisher_exact(tab)
    md()
    md(f"v1-ok/v2-ok-değil oranı sınıflar arasında, Fisher kesin: p = {p:.3g}.")
    md()
    bad = t[t.status != "ok"]
    if len(bad):
        md("Aileye göre: " + ", ".join(f"{k} {v}" for k, v in bad.groupby(['cls', 'family']).size().items()))
        md()


def monkey_dist(p):
    import collections
    c = collections.Counter()
    if not p.exists():
        return c
    for line in p.read_text(errors="replace").splitlines():
        m = re.match(r":Sending (\w+)", line)
        if m:
            c[m.group(1)] += 1
        elif line.startswith(":Switch"):
            c["AppSwitch"] += 1
    return c


def triggers(q, meta):
    import collections
    md("## 5. Tetikleme betimlemesi (ON_KAYIT §6.7, önceden kayıtlı)")
    md()
    s1 = [s for s in meta.index if s in q.index and q.loc[s, "stage"] == 1]
    m = meta.loc[s1]
    md(f"Aşama 1 v2 koşuları: {len(m)} (tüm durumlar). UI sürücüsü: "
       + ", ".join(f"{k} {v}" for k, v in m.ui_driver.fillna("?").value_counts().items()) + ".")
    md()
    md(f"Ön planda kalma oranı: medyan {m.fg_ratio.median():.2f}, ortalama {m.fg_ratio.mean():.2f}, "
       f"<0,5 olan koşu {int((m.fg_ratio < 0.5).sum())}. Yeniden başlatma: toplam {int(m.relaunches.fillna(0).sum())}, "
       f"en az bir kez olan koşu {int((m.relaunches.fillna(0) > 0).sum())}.")
    md()
    md("| tetikleyici | uygulanabilir | başarılı | başarısız |")
    md("|---|---|---|---|")
    keys = ["accessibility", "notification_listener", "sms_role", "sms1", "sms2", "sms3", "call", "call_end", "broadcasts"]
    rows = []
    for k in keys:
        app = ok = fail = 0
        for tr in m.triggers:
            t = tr.get(k)
            if not t or t.get("applicable") is False:
                continue
            app += 1
            good = (t.get("applied") is True and t.get("bound") is not False
                    and all((t.get("detail") or {}).values()))
            ok += bool(good)
            fail += not good
        rows.append({"trigger": k, "applicable": app, "ok": ok, "fail": fail})
        md(f"| {k} | {app} | {ok} | {fail} |")
    pd.DataFrame(rows).to_csv(OUT / "tetikleyiciler.csv", index=False)
    md()
    tot = collections.Counter()
    for d in m.dir:
        tot += monkey_dist(Path(d) / "monkey.log")
    n = sum(tot.values()) or 1
    md("Monkey olay dağılımı (tüm aşama 1 koşuları): " + ", ".join(f"{k} {100 * v / n:.0f}%" for k, v in tot.most_common()) + ".")
    md()
    pb = m.port_block_total.fillna(0)
    md(f"Engellenen SMTP/IRC (25/465/587/6667) paket: {int(pb.sum())} toplam; en az bir engellenen koşu {int((pb > 0).sum())}.")
    md()
    cap_b = cap_a = n_s = 0
    for d in m[m.status == "ok"].dir:
        fs = list(Path(d).glob("strings_all_t*.json"))
        if not fs:
            continue
        n_s += 1
        js = [json.loads(f.read_text(encoding="utf-8")) for f in fs]
        cap_b += any(j.get("first_cap_reached") for j in js)
        cap_a += any(j.get("tokens_capped") for j in js)
    md(f"Bellek tavanına ulaşan koşu (ok, n={n_s}): v2(b) kuralıyla (ilk 3000) {cap_b} ({cap_b / max(1, n_s):.0%}); "
       f"v2(a) belirteç tavanı (50 000) {cap_a} ({cap_a / max(1, n_s):.0%}).")
    md()


# ============================================================ sonradan eklenenler
def full_table(mode):
    fD = pd.read_csv(V2 / mode / "features_D.csv")
    fN = pd.read_csv(V2 / mode / "features_net.csv")
    rt = pd.read_csv(V2 / mode / "runs_table.csv")
    fS = pd.read_csv(V1 / "features_static.csv")
    fNn = fN.drop(columns=["label", "group"], errors="ignore").add_prefix("net_").rename(columns={"net_sha256": "sha256"})
    keep = [c for c in ("sha256", "label", "group", "family", "first_submission", "observed_s", "n_errors", "scan_capped_any") if c in rt]
    t = rt[keep].merge(fD.drop(columns=["label", "group", "family"], errors="ignore"), on="sha256", how="left") \
        .merge(fNn, on="sha256", how="left").merge(fS, on="sha256", how="inner")
    return t[t.label.isin([0, 1])].drop_duplicates("sha256").reset_index(drop=True)


SHORTCUT = lambda c: c == "s_target_sdk" or c.startswith("s_apkid_") or "profileinstaller" in c  # noqa: E731


def cv_sets(table, sets, tag):
    from sklearn.metrics import roc_auc_score
    y = table.label.values.astype(int)
    g = table.group.values
    rows = []
    for sname, cols in sets.items():
        X = table[cols].apply(pd.to_numeric, errors="coerce")
        for mname in ("RF", "XGB"):
            folds, cm, oof = RA.run_cv(X, y, g, mname, RA.SEEDS)
            p = oof.groupby("idx").proba.mean().sort_index().values
            rows.append({"veri": tag, "set": sname, "model": mname, "n": len(y), "n_feat": len(cols),
                         "f1": folds.f1.mean(), "f1_sd": folds.f1.std(), "acc": folds.accuracy.mean(),
                         "auc_oof": roc_auc_score(y, p)})
            print(f"   {tag} {sname:14s} {mname} F1={rows[-1]['f1']:.3f} AUC={rows[-1]['auc_oof']:.3f}", flush=True)
    return rows


def table61(v2ok_stage):
    md("## 6. Tablo 6.1 kümeleri (a)–(f), v2 verisiyle — sonradan eklendi (keşifsel)")
    md()
    md("ON_KAYIT §8: aşama 2 betimsel; bu analiz ön kayıtta yok. Statik özellikler v1 ile aynı (aynı APK). "
       "Dinamik/ağ/D sütunları v2 koşusundan. RF ve XGB, StratifiedGroupKFold 5 × 5 seed. F1 = fold ortalaması; "
       "AUC = 5 seed OOF ortalamasının AUC'si.")
    md()
    rows = []
    v1t = pd.read_csv(V1 / "features_all.csv")
    sets1, _ = RA.feature_sets(v1t)
    rows += cv_sets(v1t, sets1, "v1 (tümü)")
    for mode in ("b", "a"):
        t = full_table(mode)
        sets, _ = RA.feature_sets(t)
        rows += cv_sets(t, sets, f"v2({mode})")
    # kestirme testi
    md2 = []
    for tag, t in (("v1 (tümü)", v1t), ("v2(b)", full_table("b"))):
        sets, _ = RA.feature_sets(t)
        drop = sorted({c for s in ("a_static", "e_all", "f_static+D") for c in sets[s] if SHORTCUT(c)})
        md2.append(f"{tag}: çıkarılan {len(drop)} sütun ({', '.join(drop[:12])}{' …' if len(drop) > 12 else ''})")
        sub = {f"{s}−kestirme": [c for c in sets[s] if not SHORTCUT(c)] for s in ("a_static", "e_all", "f_static+D")}
        rows += cv_sets(t, sub, tag)
    r = pd.DataFrame(rows)
    r.to_csv(OUT / "tablo61_v2_ve_kestirme.csv", index=False)
    piv = r.pivot_table(index="set", columns=["veri", "model"], values="f1")
    md("F1 (ortalama):")
    md()
    md(mdtable(piv))
    md()
    md("OOF AUC:")
    md()
    md(mdtable(r.pivot_table(index="set", columns=["veri", "model"], values="auc_oof")))
    md()
    md("## 7. Kestirme testi — sonradan eklendi (keşifsel)")
    md()
    md("(a), (e), (f) kümelerinden `s_target_sdk`, `s_apkid_*` ve androidx/profileinstaller özellikleri çıkarıldı; "
       "sonuçlar yukarıdaki tablolarda `−kestirme` satırları.")
    for s in md2:
        md(f"- {s}")
    md()
    return r


def rq1(q, v1, a, b):
    md("## 8. RQ1: sınıf farkı, Holm ve etki büyüklüğü; oranlarda 0/0 ayrı — sonradan eklendi (keşifsel)")
    md()
    md("Mann-Whitney U (malware vs benign) her D sütunu için; r = 2U/(n₁n₂) − 1 (pozitif = malware yüksek); "
       "Holm 14 sütun üzerinde, veri kümesi başına. D1_ratio paydası |dinamik alan| = 0 ise, D4_ratio paydası "
       "|bellek URL+IP| = 0 ise 0/0 sayılır: oran testinden çıkarılır, 0/0 payı ayrıca Fisher ile karşılaştırılır.")
    md()
    rows = []
    for tag, df in (("v1 (tümü)", v1[v1.label.isin([0, 1])]), ("v2(b)", b[b.label.isin([0, 1])]),
                    ("v2(a)", a[a.label.isin([0, 1])])):
        df = df[df.index.isin(q.index) | (tag == "v1 (tümü)")]
        res = []
        for d in D14:
            v = pd.to_numeric(df[d], errors="coerce")
            und = pd.Series(False, index=df.index)
            if d == "D1_ratio":
                und = df.n_dyn_domains.fillna(0) == 0
            elif d == "D4_ratio":
                und = (df.n_mem_urls.fillna(0) + df.n_mem_ips.fillna(0)) == 0
            xm = v[(df.label == 1) & ~und].dropna()
            xb = v[(df.label == 0) & ~und].dropna()
            u = stats.mannwhitneyu(xm, xb)
            r = 2 * u.statistic / (len(xm) * len(xb)) - 1
            extra = {}
            if d in ("D1_ratio", "D4_ratio"):
                um, ub = und[df.label == 1], und[df.label == 0]
                _, pf = stats.fisher_exact([[um.sum(), len(um) - um.sum()], [ub.sum(), len(ub) - ub.sum()]])
                extra = {"pay_0bolu0_malware": um.mean(), "pay_0bolu0_benign": ub.mean(), "p_0bolu0_fisher": pf}
            res.append({"veri": tag, "D": d, "n_mal": len(xm), "n_ben": len(xb), "med_mal": xm.median(),
                        "med_ben": xb.median(), "r": r, "p": u.pvalue, **extra})
        rr = pd.DataFrame(res)
        rr["p_holm"] = holm(rr.p.values)
        rows.append(rr)
    R = pd.concat(rows)
    R.to_csv(OUT / "rq1_holm.csv", index=False)
    for tag in R.veri.unique():
        t = R[R.veri == tag]
        md(f"**{tag}**")
        md()
        md("| D | n M/B | medyan M | medyan B | r | p | p Holm | 0/0 payı M / B (p) |")
        md("|---|---|---|---|---|---|---|---|")
        for x in t.itertuples():
            z = (f"{x.pay_0bolu0_malware:.0%} / {x.pay_0bolu0_benign:.0%} ({x.p_0bolu0_fisher:.3g})"
                 if isinstance(getattr(x, "pay_0bolu0_malware", None), float) and not np.isnan(x.pay_0bolu0_malware) else "")
            md(f"| {x.D} | {x.n_mal}/{x.n_ben} | {x.med_mal:g} | {x.med_ben:g} | {x.r:+.2f} | {x.p:.3g} | {x.p_holm:.3g} | {z} |")
        md()
    return R


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-ml", action="store_true")
    ap.add_argument("--quick", action="store_true", help="tek seed, yalnız deneme")
    args = ap.parse_args()
    if args.quick:
        RA.SEEDS = [440]
        global OUT
        OUT = V2 / "analiz_deneme"
    OUT.mkdir(parents=True, exist_ok=True)
    q, v1, a, b, meta = prepare()
    ok_v2 = set(meta[meta.status == "ok"].index)
    S1 = [s for s in q.index if q.loc[s, "stage"] == 1 and s in v1.index and s in b.index and s in a.index and s in ok_v2]
    md("# v2 tetikleme deneyi — analiz çıktısı")
    md()
    md(f"Aşama 1 eş kümesi (v1 ok ∧ v2 ok): **{len(S1)}** APK — malware "
       f"{sum(q.loc[s, 'cls'] == 'malware' for s in S1)}, benign {sum(q.loc[s, 'cls'] == 'benign' for s in S1)}. "
       f"Host: " + ", ".join(f"{k} {v}" for k, v in meta.loc[S1, 'host'].value_counts().items()) + ".")
    pc = b.loc[S1, "pcap_ok"].mean()
    md(f"v2(b)'de pcap/pcap özeti okunan oran: {pc:.0%}.")
    md()
    sig = machine_effect(q, v1, a, b, meta, S1)
    res, w = paired(q, v1, a, b, meta, S1)
    if sig:
        for h in ("nisa", "isil"):
            md(f"### Host = {h} (makine etkisi nedeniyle ayrıca)")
            md()
            Sh = [s for s in S1 if meta.loc[s, "host"] == h]
            md("| sınıf | n | v1 | v2(b) | v2(a) | McNemar v1→v2(b) p |")
            md("|---|---|---|---|---|---|")
            for c in ("malware", "benign"):
                ss = [s for s in Sh if q.loc[s, "cls"] == c]
                x, y, z = anyD(v1.loc[ss]), anyD(b.loc[ss]), anyD(a.loc[ss])
                md(f"| {c} | {len(ss)} | {x.mean():.1%} | {y.mean():.1%} | {z.mean():.1%} | {mcnemar(x, y)[2]:.3g} |")
            md()
    pt = ci = None
    if not args.no_ml:
        pt, ci = auc_analysis(q, v1, a, b, S1)
    exclusions(q, v1, meta)
    triggers(q, meta)
    # karar kuralı
    mal = res["malware"]
    i_ok = mal["mc_trig"][2] < 0.05 and mal["v2b"] > mal["v1"]
    md("## Karar kuralı (ON_KAYIT §6, önceden)")
    md()
    md(f"(i) malware any-D>0: v1 {mal['v1']:.1%} → v2(b) {mal['v2b']:.1%}, McNemar p = {mal['mc_trig'][2]:.3g} → "
       f"**{'sağlandı' if i_ok else 'sağlanmadı'}**.")
    if pt is not None:
        ii_ok = ci["d_b_v1"][0] > 0
        md(f"(ii) AUC(v2(b)) − AUC(v1) = {pt['d_b_v1']:+.3f}, %95 GA [{ci['d_b_v1'][0]:+.3f}, {ci['d_b_v1'][1]:+.3f}] → "
           f"**{'sağlandı' if ii_ok else 'sağlanmadı'}**.")
        verdict = ("H1 desteklendi." if i_ok and ii_ok else
                   "Tetikleme gözlenen davranışı artırdı ama ayırt ediciliği artırmadı." if i_ok else
                   "Teşhis desteklenmedi.")
        md()
        md(f"**Sonuç: {verdict}**")
    md()
    if not args.no_ml:
        table61(None)
    rq1(q, v1, a, b)
    (OUT / "OZET.md").write_text("\n".join(md_lines), encoding="utf-8")


if __name__ == "__main__":
    main()
