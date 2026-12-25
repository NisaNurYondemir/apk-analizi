"""Monkey'in başlatıcıya düşmesinin (uygulama dışına kaçan olaylar) model hatasına etkisi.

Soru: başlatıcıya düşen koşuları yeniden çalıştırmak dinamik ve genel F1'i ne kadar artırabilir?
Yeniden koşmadan, eldeki OOF (out-of-fold) tahminlerden iki ÜST SINIR hesaplanır:
  UB_tam   : etkilenen koşulardaki BÜTÜN hatalar düzelseydi (mutlak tavan; gerçekçi değil).
  UB_esit  : etkilenen koşuların hata oranı, aynı sınıftaki etkilenmeyen koşularınkine
             inseydi (beklenen sayımlarla F1). "Kaçma olmasaydı etkilenmeyenler gibi olurdu"
             varsayımı; nedensel değil, gözlemsel bir üst tahmin.
Ayrıca: etkilenen/etkilenmeyen koşularda hata oranı (sınıf içinde, Fisher kesin testi),
dışarıda geçen pay ile koşu hatası arasındaki Spearman korelasyonu ve dinamik özellik
dağılımları (sınıf içinde Mann-Whitney U; Mann & Whitney 1947).
Girdi:
  --oof   results/oof_predictions.csv (run_all_analysis.py)
  --ml    monkey_launcher.csv (Nisa: sha256, ui_driver, events_total, events_outside, outside_share)
  --feat  results dizini (features_D.csv, features_net.csv)
Çıktı: --out altında monkey_impact.csv, monkey_feature_tests.csv, MONKEY_IMPACT.md
Hiçbir sayı elle girilmez; hepsi bu dosyalardan hesaplanır.
"""
import argparse
import os

import numpy as np
import pandas as pd
from scipy.stats import fisher_exact, mannwhitneyu, spearmanr


def f1_from(tp, fp, fn):
    return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oof", required=True)
    ap.add_argument("--ml", required=True)
    ap.add_argument("--feat", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    oof = pd.read_csv(a.oof)
    ml = pd.read_csv(a.ml)
    ml["grp"] = np.where(ml.ui_driver != "monkey", "tap_loop",
                         np.where(ml.outside_share > 0, "etkilenen", "etkilenmeyen"))
    oof = oof.merge(ml[["sha256", "grp", "outside_share"]], on="sha256", how="left")
    oof["grp"] = oof["grp"].fillna("bilinmiyor")
    oof["err"] = (oof.pred != oof.label).astype(int)

    rows = []
    for (fs, mo), g in oof.groupby(["feature_set", "model"]):
        # koşu bazında hata oranı (seed'ler üzerinden ortalama)
        per = g.groupby(["sha256", "label", "grp"], as_index=False).agg(err=("err", "mean"),
                                                                         share=("outside_share", "first"))
        r = {"feature_set": fs, "model": mo}
        for lab, ln in ((1, "mal"), (0, "ben")):
            pa = per[(per.label == lab) & (per.grp == "etkilenen")]
            pu = per[(per.label == lab) & (per.grp == "etkilenmeyen")]
            r[f"n_etk_{ln}"], r[f"n_etkmez_{ln}"] = len(pa), len(pu)
            r[f"hata_etk_{ln}"] = pa.err.mean()
            r[f"hata_etkmez_{ln}"] = pu.err.mean()
            # Fisher: seed'ler üzerinden toplam hata sayıları (koşu × seed)
            ga = g[(g.label == lab) & (g.grp == "etkilenen")]
            gu = g[(g.label == lab) & (g.grp == "etkilenmeyen")]
            tab = [[ga.err.sum(), len(ga) - ga.err.sum()], [gu.err.sum(), len(gu) - gu.err.sum()]]
            r[f"fisher_p_{ln}"] = fisher_exact(tab)[1] if len(ga) and len(gu) else np.nan
            if len(pa) > 5 and pa.err.nunique() > 1:
                r[f"spearman_pay_hata_{ln}"], r[f"spearman_p_{ln}"] = spearmanr(pa.share, pa.err)
        # F1'ler seed bazında
        f_obs, f_tam, f_esit = [], [], []
        for _, s in g.groupby("seed"):
            tp = ((s.pred == 1) & (s.label == 1)).sum()
            fp = ((s.pred == 1) & (s.label == 0)).sum()
            fn = ((s.pred == 0) & (s.label == 1)).sum()
            f_obs.append(f1_from(tp, fp, fn))
            aff = s.grp == "etkilenen"
            fp_a = ((s.pred == 1) & (s.label == 0) & aff).sum()
            fn_a = ((s.pred == 0) & (s.label == 1) & aff).sum()
            f_tam.append(f1_from(tp + fn_a, fp - fp_a, fn - fn_a))
            # etkilenenlerin hata oranı = aynı sınıftaki etkilenmeyenlerin oranı
            un = s.grp == "etkilenmeyen"
            fnr_u = ((s.pred == 0) & (s.label == 1) & un).sum() / max(((s.label == 1) & un).sum(), 1)
            fpr_u = ((s.pred == 1) & (s.label == 0) & un).sum() / max(((s.label == 0) & un).sum(), 1)
            n_am = ((s.label == 1) & aff).sum()
            n_ab = ((s.label == 0) & aff).sum()
            fn2 = fn - fn_a + fnr_u * n_am
            fp2 = fp - fp_a + fpr_u * n_ab
            tp2 = tp + fn_a - fnr_u * n_am
            f_esit.append(f1_from(tp2, fp2, fn2))
        r["f1_gozlenen"] = np.mean(f_obs)
        r["f1_UB_esit"] = np.mean(f_esit)
        r["f1_UB_tam"] = np.mean(f_tam)
        r["dF1_UB_esit"] = r["f1_UB_esit"] - r["f1_gozlenen"]
        r["dF1_UB_tam"] = r["f1_UB_tam"] - r["f1_gozlenen"]
        rows.append(r)
    res = pd.DataFrame(rows)
    res.to_csv(os.path.join(a.out, "monkey_impact.csv"), index=False)

    # Dinamik özellik dağılımları: etkilenen vs etkilenmeyen, sınıf içinde
    fD = pd.read_csv(os.path.join(a.feat, "features_D.csv"))
    fN = pd.read_csv(os.path.join(a.feat, "features_net.csv"))
    fN = fN.drop(columns=[c for c in ("label", "group") if c in fN.columns]).add_prefix("net_") \
           .rename(columns={"net_sha256": "sha256"})
    f = fD.merge(fN, on="sha256", how="left").merge(ml[["sha256", "grp"]], on="sha256", how="inner")
    cols = [c for c in f.columns if (c in ("D1", "D2", "D3", "D4", "D5", "D1_ratio", "D4_ratio")
                                     or c.startswith("net_")) and pd.api.types.is_numeric_dtype(f[c])]
    tests = []
    for lab, ln in ((1, "malware"), (0, "benign")):
        for c in cols:
            x = f[(f.label == lab) & (f.grp == "etkilenen")][c].dropna()
            y = f[(f.label == lab) & (f.grp == "etkilenmeyen")][c].dropna()
            if len(x) < 5 or len(y) < 5:
                continue
            p = mannwhitneyu(x, y).pvalue if (x.nunique() + y.nunique()) > 2 else 1.0
            tests.append({"sinif": ln, "ozellik": c, "medyan_etk": x.median(), "medyan_etkmez": y.median(),
                          "ort_etk": x.mean(), "ort_etkmez": y.mean(), "p": p})
    t = pd.DataFrame(tests)
    if len(t):
        # Holm düzeltmesi (Holm 1979), sınıf başına
        t["p_holm"] = np.nan
        for ln, g in t.groupby("sinif"):
            order = g.p.sort_values().index
            m = len(order)
            adj, run = [], 0
            for i, ix in enumerate(order):
                run = max(run, min(1.0, (m - i) * t.loc[ix, "p"]))
                adj.append((ix, run))
            for ix, v in adj:
                t.loc[ix, "p_holm"] = v
    t.to_csv(os.path.join(a.out, "monkey_feature_tests.csv"), index=False)

    n = ml.groupby(["source", "grp"]).size().unstack(fill_value=0)
    L = ["# Monkey başlatıcıya düşme etkisi (otomatik üretildi)", "",
         "Koşu grupları (monkey_launcher.csv):", "", n.to_markdown(), "",
         "## Hata oranı ve F1 üst sınırları (OOF, 5 seed ortalaması)", "",
         "| Set | Model | hata etk. mal | hata etkmez. mal | p | hata etk. ben | hata etkmez. ben | p | F1 | F1 UB eşit | F1 UB tam |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for _, r in res.iterrows():
        L.append(f"| {r.feature_set} | {r.model} | {r.hata_etk_mal:.3f} | {r.hata_etkmez_mal:.3f} | {r.fisher_p_mal:.2g} | "
                 f"{r.hata_etk_ben:.3f} | {r.hata_etkmez_ben:.3f} | {r.fisher_p_ben:.2g} | {r.f1_gozlenen:.3f} | "
                 f"{r.f1_UB_esit:.3f} ({r.dF1_UB_esit:+.3f}) | {r.f1_UB_tam:.3f} ({r.dF1_UB_tam:+.3f}) |")
    if len(t):
        sig = t[t.p_holm < 0.05]
        L += ["", f"## Dinamik özellik farkları (sınıf içi Mann-Whitney, Holm): {len(sig)}/{len(t)} anlamlı", ""]
        if len(sig):
            L += [sig.to_markdown(index=False)]
    with open(os.path.join(a.out, "MONKEY_IMPACT.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
