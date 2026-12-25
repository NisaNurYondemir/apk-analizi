#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ek_metrikler.py — F1'i tamamlayan eşikten bağımsız metrikler ve taban çizgileri.

Girdi : <results>/oof_predictions.csv (run_all_analysis.py çıktısı), <results>/features_D.csv
Çıktı : <results>/ek_metrikler.csv      küme × model: ROC-AUC, PR-AUC, dengeli doğruluk, F1 (seed ortalaması ± std)
        <results>/ek_altkume_D.csv      yalnız-D modelinin (d_D_only) davranış görülen alt kümelerdeki başarımı
        <results>/ek_numbers.json       rapordaki tekil sayılar (make_report.py bunları report_numbers.json ile birleştirir)
        <results>/EK_METRIKLER.md, EK_ALTKUME.md   rapora {{MD:...}} ile giren tablolar

Hiçbir sayı elle girilmez; hepsi OOF tahminlerinden hesaplanır. Model yeniden eğitilmez, eşik değiştirilmez.

Literatür:
- ROC-AUC: Hanley & McNeil (1982), Radiology 143(1):29–36; Fawcett (2006), Pattern Recognition Letters 27(8):861–874.
  AUC = rastgele seçilen bir pozitifin rastgele seçilen bir negatiften yüksek puan alma olasılığı; rastgele model 0,5.
- Dengeli doğruluk = (TPR + TNR) / 2: Brodersen vd. (2010), ICPR, 3121–3124; rastgele model 0,5.
- "Her örneğe pozitif de" sınıflandırıcısının F1'i = 2π / (1 + π), π = pozitif oranı:
  Flach & Kull (2015), "Precision-Recall-Gain Curves: PR Analysis Done Right", NeurIPS.
- PR-AUC (average precision) tabanı = π: Saito & Rehmsmeier (2015), PLOS ONE 10(3):e0118432.
- Güven aralığı: APK düzeyinde bootstrap (Efron 1979), 2000 tekrar, seed 440; olasılıklar 5 seed üzerinden ortalanır.

Alt küme analizi SONRADAN (post-hoc) tanımlanmıştır; raporda öyle belirtilmelidir:
- net_trafik : koşuda en az bir ağ alan adı görülen APK'lar (n_dyn_domains_net > 0)
- herhangi_D : D1–D5'ten en az biri > 0 olan APK'lar
Kullanım: python3 ek_metrikler.py --results results_final
"""
import argparse, json, os
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, average_precision_score, balanced_accuracy_score, f1_score

B, SEED = 2000, 440


def per_seed(g):
    r = []
    for _, x in g.groupby("seed"):
        r.append(dict(auc=roc_auc_score(x.label, x.proba), ap=average_precision_score(x.label, x.proba),
                      ba=balanced_accuracy_score(x.label, x.pred), f1=f1_score(x.label, x.pred)))
    return pd.DataFrame(r)


def boot_auc(g):
    a = g.groupby("sha256").agg(label=("label", "first"), proba=("proba", "mean"))
    y, p = a.label.values, a.proba.values
    rng = np.random.default_rng(SEED)
    v = []
    for _ in range(B):
        i = rng.integers(0, len(y), len(y))
        if y[i].min() != y[i].max():
            v.append(roc_auc_score(y[i], p[i]))
    return float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))


def tr(x, nd=3):
    return f"{x:.{nd}f}".replace(".", ",")


def md(df):
    cols = list(df.columns)
    out = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    out += ["| " + " | ".join(str(v) for v in row) + " |" for row in df.values]
    return "\n".join(out)


AD = {"a_static": "(a) statik", "b_dynamic": "(b) dinamik", "c_static+dyn": "(c) statik+dinamik",
      "d_D_only": "(d) yalnız D", "e_all": "(e) hepsi", "f_static+D": "(f) statik+D"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    R = ap.parse_args().results
    O = pd.read_csv(os.path.join(R, "oof_predictions.csv"))
    D = pd.read_csv(os.path.join(R, "features_D.csv")).drop_duplicates("sha256").set_index("sha256")

    lab = O.drop_duplicates("sha256").set_index("sha256").label
    pi = float(lab.mean())
    N = {"ek_n_apk": int(len(lab)), "ek_pi": pi, "ek_f1_hepsi_malware": 2 * pi / (1 + pi)}

    rows, mdrows = [], []
    for (fs, mo), g in O.groupby(["feature_set", "model"], sort=False):
        s = per_seed(g)
        lo, hi = boot_auc(g)
        rows.append(dict(feature_set=fs, model=mo, auc_mean=s.auc.mean(), auc_std=s.auc.std(), auc_ci95_low=lo,
                         auc_ci95_high=hi, ap_mean=s.ap.mean(), ba_mean=s.ba.mean(), ba_std=s.ba.std(), f1_mean=s.f1.mean()))
        mdrows.append([AD.get(fs, fs), mo, f"{tr(s.auc.mean())} [{tr(lo)}–{tr(hi)}]", tr(s.ap.mean()), tr(s.ba.mean()), tr(s.f1.mean())])
        k = f"ek_{fs}_{mo}".replace("+", "_")
        N.update({k + "_auc": s.auc.mean(), k + "_auc_lo": lo, k + "_auc_hi": hi, k + "_ba": s.ba.mean(), k + "_f1": s.f1.mean()})
    E = pd.DataFrame(rows)
    E.to_csv(os.path.join(R, "ek_metrikler.csv"), index=False)
    mdrows.append(["Taban: rastgele", "—", "0,500", tr(pi), "0,500", "—"])
    mdrows.append(["Taban: her APK'ya \"malware\"", "—", "0,500", tr(pi), "0,500", tr(N["ek_f1_hepsi_malware"])])
    open(os.path.join(R, "EK_METRIKLER.md"), "w", encoding="utf-8").write(
        md(pd.DataFrame(mdrows, columns=["Küme", "Model", "ROC-AUC [%95 GA]", "PR-AUC", "Dengeli doğruluk", "F1"])) + "\n")

    # Alt kümeler (post-hoc): yalnız-D modeli
    dcols = ["D1", "D2", "D3", "D4", "D5"]
    subsets = {"tum_veri": pd.Series(True, index=D.index),
               "net_trafik": D.n_dyn_domains_net.fillna(0) > 0,
               "herhangi_D": D[dcols].fillna(0).sum(axis=1) > 0}
    AD_SUB = {"tum_veri": "Tüm veri", "net_trafik": "Ağ trafiği görülen", "herhangi_D": "En az bir D > 0"}
    srows, smd = [], []
    dd = O[O.feature_set == "d_D_only"]
    for sub, mask in subsets.items():
        keep = set(D.index[mask]) & set(lab.index)
        nm, nb = int(lab[list(keep)].sum()), int(len(keep) - lab[list(keep)].sum())
        for mo, g in dd.groupby("model"):
            g = g[g.sha256.isin(keep)]
            s = per_seed(g)
            lo, hi = boot_auc(g)
            srows.append(dict(subset=sub, model=mo, n_apk=len(keep), n_malware=nm, n_benign=nb, auc_mean=s.auc.mean(),
                              auc_ci95_low=lo, auc_ci95_high=hi, ba_mean=s.ba.mean(), f1_mean=s.f1.mean()))
            smd.append([AD_SUB[sub], mo, f"{len(keep)} ({nm}/{nb})", f"{tr(s.auc.mean())} [{tr(lo)}–{tr(hi)}]", tr(s.ba.mean()), tr(s.f1.mean())])
            N[f"ek_alt_{sub}_{mo}_auc"] = s.auc.mean(); N[f"ek_alt_{sub}_{mo}_f1"] = s.f1.mean()
            N[f"ek_alt_{sub}_n"] = len(keep); N[f"ek_alt_{sub}_nm"] = nm
    pd.DataFrame(srows).to_csv(os.path.join(R, "ek_altkume_D.csv"), index=False)
    open(os.path.join(R, "EK_ALTKUME.md"), "w", encoding="utf-8").write(
        md(pd.DataFrame(smd, columns=["Alt küme", "Model", "APK (malware/benign)", "ROC-AUC [%95 GA]", "Dengeli doğruluk", "F1"])) + "\n")

    sifir = D.loc[D.index.isin(lab.index)]
    z = sifir[dcols].fillna(0).sum(axis=1) == 0
    N["ek_malware_D_sifir"] = int((z & (lab.reindex(sifir.index) == 1)).sum())
    N["ek_benign_D_sifir"] = int((z & (lab.reindex(sifir.index) == 0)).sum())
    N["ek_malware_n"] = int((lab == 1).sum()); N["ek_benign_n"] = int((lab == 0).sum())
    json.dump(N, open(os.path.join(R, "ek_numbers.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    print(E.round(3).to_string(index=False)); print(pd.DataFrame(srows).round(3).to_string(index=False))
    print({k: v for k, v in N.items() if not k.startswith("ek_") or "sifir" in k or k in ("ek_pi", "ek_f1_hepsi_malware")})


if __name__ == "__main__":
    main()
