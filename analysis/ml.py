"""Model, değerlendirme, ablation, SHAP ve grafikler.

Yöntem (belge §3.3): gruplu 5-fold × 5 seed çapraz doğrulama (StratifiedGroupKFold);
grup = malware ailesi / benign paket adı -> ilişkili örnekler train ve test arasında bölünmez
(hocanın 11. maddesi; Arp et al. 2022 "Dos and Don'ts", TESSERACT 2019).
Modeller: RandomForest, XGBoost. Metrikler: Accuracy, Precision, Recall, F1, ROC-AUC, Confusion Matrix.
Ek: train/test süreleri, XGBoost tur başına logloss, RF OOB–ağaç sayısı, SHAP (Lundberg & Lee 2017),
ablation (her D skoru tek tek çıkarılır), obfuscated/packed alt küme (APKiD), Mann-Whitney U.

Kullanım: python ml.py [--seeds 5] [--quick]
"""
from __future__ import annotations

import argparse
import json
import time
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedGroupKFold
from xgboost import XGBClassifier

from common import FIG, OUT

warnings.filterwarnings("ignore")

# Grafik renkleri (dataviz varsayılan paleti, açık zemin): sınıf kimliği sabit
C_BEN, C_MAL = "#257de0", "#f47230"
C_RF, C_XGB = "#257de0", "#f47230"
TXT, TXT2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#bdbdbd", "axes.labelcolor": TXT,
                     "xtick.color": TXT2, "ytick.color": TXT2, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
                     "figure.dpi": 150, "savefig.bbox": "tight"})

META_COLS = {"sha256", "label", "family", "group", "year", "package", "status"}


def load():
    df = pd.read_csv(OUT / "features.csv")
    df = df[df["label"].isin([0, 1])].reset_index(drop=True)
    groups = json.loads((OUT / "feature_groups.json").read_text(encoding="utf-8"))
    return df, groups


def feature_sets(groups: dict) -> dict[str, list[str]]:
    D = sum((groups[k] for k in ("D1", "D2", "D3", "D4", "D5")), [])
    dyn = D + groups["net"] + groups["dyn_other"]
    hybrid = groups["static"] + dyn
    sets = {"static": groups["static"], "dynamic": dyn, "D1-D5": D, "hybrid": hybrid}
    for k in ("D1", "D2", "D3", "D4", "D5"):
        sets[f"hybrid-{k}"] = [c for c in hybrid if c not in groups[k]]
    sets["hybrid-net"] = [c for c in hybrid if c not in groups["net"]]
    return sets


def make_model(name: str, seed: int):
    if name == "RF":
        return RandomForestClassifier(n_estimators=500, n_jobs=-1, random_state=seed)
    return XGBClassifier(n_estimators=400, max_depth=6, learning_rate=0.05, subsample=0.8,
                         colsample_bytree=0.8, eval_metric="logloss", n_jobs=-1, random_state=seed)


def metrics(y, p, s) -> dict:
    out = {"accuracy": accuracy_score(y, p), "precision": precision_score(y, p, zero_division=0),
           "recall": recall_score(y, p, zero_division=0), "f1": f1_score(y, p, zero_division=0)}
    out["roc_auc"] = roc_auc_score(y, s) if len(set(y)) == 2 else np.nan
    return out


def cross_validate(df, sets, set_names, seeds, models=("RF", "XGB")):
    y = df["label"].values
    g = df["group"].values
    obf = df.get("obfuscated", pd.Series(0, index=df.index)).values.astype(bool)
    rows, cms, curves = [], {}, []
    for seed in seeds:
        cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
        for fold, (tr, te) in enumerate(cv.split(df, y, g)):
            assert not set(g[tr]) & set(g[te])  # grup sızıntısı yok
            for fs in set_names:
                X = df[sets[fs]].values.astype(float)
                for mname in models:
                    m = make_model(mname, seed)
                    t0 = time.perf_counter()
                    if mname == "XGB" and fs == "hybrid":
                        m.fit(X[tr], y[tr], eval_set=[(X[tr], y[tr]), (X[te], y[te])], verbose=False)
                        ev = m.evals_result()
                        curves.append({"seed": seed, "fold": fold,
                                       "train": ev["validation_0"]["logloss"],
                                       "test": ev["validation_1"]["logloss"]})
                    else:
                        m.fit(X[tr], y[tr])
                    t_train = time.perf_counter() - t0
                    t0 = time.perf_counter()
                    s = m.predict_proba(X[te])[:, 1]
                    t_test = time.perf_counter() - t0
                    p = (s >= 0.5).astype(int)
                    r = {"seed": seed, "fold": fold, "features": fs, "model": mname,
                         "n_train": len(tr), "n_test": len(te),
                         "train_s": t_train, "test_ms_per_sample": 1000 * t_test / len(te)}
                    r.update(metrics(y[te], p, s))
                    o = obf[te]
                    if o.sum():
                        r["obf_n"] = int(o.sum())
                        r["obf_recall"] = recall_score(y[te][o], p[o], zero_division=0) if y[te][o].sum() else np.nan
                        r["obf_accuracy"] = accuracy_score(y[te][o], p[o])
                    rows.append(r)
                    key = (fs, mname)
                    cms[key] = cms.get(key, 0) + confusion_matrix(y[te], p, labels=[0, 1])
        print(f"  seed {seed} bitti", flush=True)
    return pd.DataFrame(rows), cms, curves


def summarize(res: pd.DataFrame) -> pd.DataFrame:
    cols = ["accuracy", "precision", "recall", "f1", "roc_auc", "train_s", "test_ms_per_sample",
            "obf_recall", "obf_accuracy"]
    cols = [c for c in cols if c in res]
    agg = res.groupby(["features", "model"])[cols].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    return agg.reset_index()


# ------------------------------------------------------------------ grafikler

def plot_cm(cms, fs="hybrid"):
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.6))
    for ax, mname in zip(axes, ("RF", "XGB")):
        cm = cms.get((fs, mname))
        if cm is None:
            continue
        ax.imshow(cm, cmap="Blues")
        ax.grid(False)
        for i in range(2):
            for j in range(2):
                v = cm[i, j]
                ax.text(j, i, f"{v}\n({v / cm[i].sum():.1%})", ha="center", va="center",
                        color="white" if v > cm.max() * 0.6 else TXT, fontsize=9)
        ax.set_xticks([0, 1], ["benign", "malware"]); ax.set_yticks([0, 1], ["benign", "malware"])
        ax.set_xlabel("Tahmin"); ax.set_ylabel("Gerçek")
        ax.set_title(f"{mname} — {fs} (5×5 CV toplamı)", fontsize=10, color=TXT)
    fig.savefig(FIG / f"confusion_{fs}.png"); plt.close(fig)


def plot_xgb_loss(curves):
    if not curves:
        return
    n = min(len(c["train"]) for c in curves)
    tr = np.mean([c["train"][:n] for c in curves], axis=0)
    te = np.array([c["test"][:n] for c in curves])
    fig, ax = plt.subplots(figsize=(6, 3.6))
    x = np.arange(1, n + 1)
    ax.plot(x, tr, color=C_RF, lw=2, label="eğitim")
    ax.plot(x, te.mean(0), color=C_XGB, lw=2, label="test (fold ortalaması)")
    ax.fill_between(x, te.mean(0) - te.std(0), te.mean(0) + te.std(0), color=C_XGB, alpha=0.15, lw=0)
    ax.set_xlabel("Boosting turu"); ax.set_ylabel("Log loss")
    ax.set_title("XGBoost — tur başına kayıp (hibrit özellikler)", fontsize=10, color=TXT)
    ax.legend(frameon=False)
    fig.savefig(FIG / "xgb_loss_curve.png"); plt.close(fig)


def plot_rf_oob(df, cols, seed=0):
    X, y = df[cols].values.astype(float), df["label"].values
    m = RandomForestClassifier(n_estimators=10, oob_score=True, warm_start=True, n_jobs=-1, random_state=seed)
    ns, errs = [], []
    for n in list(range(10, 101, 10)) + list(range(150, 501, 50)):
        m.set_params(n_estimators=n)
        m.fit(X, y)
        ns.append(n); errs.append(1 - m.oob_score_)
    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.plot(ns, errs, color=C_RF, lw=2, marker="o", ms=4)
    ax.set_xlabel("Ağaç sayısı"); ax.set_ylabel("OOB hata oranı")
    ax.set_title("RandomForest — OOB hata / ağaç sayısı (hibrit özellikler)", fontsize=10, color=TXT)
    fig.savefig(FIG / "rf_oob_curve.png"); plt.close(fig)
    pd.DataFrame({"n_trees": ns, "oob_error": errs}).to_csv(OUT / "rf_oob.csv", index=False)


def plot_ablation(summ):
    order = ["static", "dynamic", "D1-D5", "hybrid", "hybrid-D1", "hybrid-D2", "hybrid-D3",
             "hybrid-D4", "hybrid-D5", "hybrid-net"]
    s = summ[summ["features"].isin(order)]
    fig, ax = plt.subplots(figsize=(9, 3.8))
    w = 0.38
    for k, (mname, col) in enumerate((("RF", C_RF), ("XGB", C_XGB))):
        d = s[s["model"] == mname].set_index("features").reindex(order)
        x = np.arange(len(order)) + (k - 0.5) * w
        ax.bar(x, d["f1_mean"], width=w - 0.03, color=col, label=mname, yerr=d["f1_std"],
               error_kw={"elinewidth": 1, "ecolor": TXT2})
    ax.set_xticks(np.arange(len(order)), order, rotation=30, ha="right")
    lo = max(0, np.nanmin(s["f1_mean"]) - 0.1)
    ax.set_ylim(lo, 1.0); ax.set_ylabel("F1 (ortalama ± std)")
    ax.set_title("Özellik kümeleri ve ablation (her D skoru tek tek çıkarıldı)", fontsize=10, color=TXT)
    ax.legend(frameon=False, ncol=2)
    fig.savefig(FIG / "ablation_f1.png"); plt.close(fig)


def plot_feature_dist(df):
    cols = ["D1", "D2", "D3", "D4", "D5", "net_bytes_out"]
    cols = [c for c in cols if c in df]
    fig, axes = plt.subplots(1, len(cols), figsize=(2.1 * len(cols), 3.4))
    for ax, c in zip(np.atleast_1d(axes), cols):
        data = [np.log1p(df.loc[df.label == k, c].astype(float)) for k in (0, 1)]
        bp = ax.boxplot(data, widths=0.55, patch_artist=True, showfliers=True,
                        flierprops={"markersize": 3, "markeredgecolor": TXT2})
        for patch, col in zip(bp["boxes"], (C_BEN, C_MAL)):
            patch.set_facecolor(col); patch.set_alpha(0.75); patch.set_edgecolor(col)
        for med in bp["medians"]:
            med.set_color(TXT)
        ax.set_xticks([1, 2], ["benign", "malware"], fontsize=8)
        ax.set_title(c, fontsize=10, color=TXT)
    np.atleast_1d(axes)[0].set_ylabel("log(1 + değer)")
    fig.suptitle("Uyuşmazlık skorları ve giden bayt — sınıflara göre dağılım", fontsize=10, color=TXT)
    fig.savefig(FIG / "feature_distribution.png"); plt.close(fig)


def plot_family(df):
    fam = df.loc[df.label == 1, "family"].value_counts()
    top = fam.head(15)
    other = fam.iloc[15:].sum()
    if other:
        top = pd.concat([top, pd.Series({"Diğer": other})])
    fig, ax = plt.subplots(figsize=(6, 0.28 * len(top) + 1))
    ax.barh(top.index[::-1], top.values[::-1], color=C_MAL, height=0.7)
    for i, v in enumerate(top.values[::-1]):
        ax.text(v + 0.3, i, str(v), va="center", fontsize=8, color=TXT2)
    ax.set_xlabel("APK sayısı")
    ax.set_title(f"Malware aile dağılımı (n={int(fam.sum())}, {len(fam)} aile; benign n={int((df.label == 0).sum())})",
                 fontsize=10, color=TXT)
    ax.grid(axis="y", visible=False)
    fig.savefig(FIG / "family_distribution.png"); plt.close(fig)


def shap_analysis(df, cols, seed=0):
    import shap
    X = df[cols].astype(float)
    m = make_model("XGB", seed).fit(X.values, df["label"].values)
    ex = shap.TreeExplainer(m)
    sv = ex.shap_values(X.values)
    imp = pd.DataFrame({"feature": cols, "mean_abs_shap": np.abs(sv).mean(0)}).sort_values(
        "mean_abs_shap", ascending=False)
    imp.to_csv(OUT / "shap_importance.csv", index=False)
    plt.figure()
    shap.summary_plot(sv, X, max_display=20, show=False, plot_size=(8, 6))
    plt.title("SHAP — XGBoost (hibrit), ilk 20 özellik", fontsize=10)
    plt.savefig(FIG / "shap_summary.png"); plt.close("all")
    return imp


def mwu(df):
    rows = []
    for c in [c for c in df.columns if c.startswith(("D1", "D2", "D3", "D4", "D5", "net_"))]:
        a, b = df.loc[df.label == 1, c].astype(float), df.loc[df.label == 0, c].astype(float)
        if a.nunique() + b.nunique() <= 2 or not len(a) or not len(b):
            continue
        u, p = mannwhitneyu(a, b, alternative="two-sided")
        rows.append({"feature": c, "median_malware": a.median(), "median_benign": b.median(),
                     "U": u, "p": p, "rank_biserial": 1 - 2 * u / (len(a) * len(b))})
    out = pd.DataFrame(rows).sort_values("p")
    out.to_csv(OUT / "stats_mannwhitney.csv", index=False)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--quick", action="store_true", help="yalnızca static/dynamic/hybrid, 1 seed")
    args = ap.parse_args()
    df, groups = load()
    n0, n1 = int((df.label == 0).sum()), int((df.label == 1).sum())
    print(f"[i] {len(df)} örnek: benign {n0}, malware {n1}; {df['group'].nunique()} grup")
    if min(n0, n1) < 5:
        raise SystemExit("[!] Her sınıftan en az 5 örnek gerekli (benign koşuları bekleniyor).")
    sets = feature_sets(groups)
    names = ["static", "dynamic", "hybrid"] if args.quick else list(sets)
    seeds = [0] if args.quick else list(range(args.seeds))
    res, cms, curves = cross_validate(df, sets, names, seeds)
    res.to_csv(OUT / "cv_folds.csv", index=False)
    summ = summarize(res)
    summ.to_csv(OUT / "cv_summary.csv", index=False)
    pd.DataFrame([{"features": k[0], "model": k[1], "tn": v[0, 0], "fp": v[0, 1], "fn": v[1, 0], "tp": v[1, 1]}
                  for k, v in cms.items()]).to_csv(OUT / "confusion_matrices.csv", index=False)
    plot_cm(cms, "hybrid"); plot_cm(cms, "static")
    plot_xgb_loss(curves)
    plot_rf_oob(df, sets["hybrid"])
    plot_ablation(summ)
    plot_feature_dist(df)
    plot_family(df)
    imp = shap_analysis(df, sets["hybrid"])
    st = mwu(df)
    pd.set_option("display.width", 200)
    print(summ[["features", "model", "accuracy_mean", "precision_mean", "recall_mean", "f1_mean",
                "f1_std", "roc_auc_mean", "train_s_mean", "test_ms_per_sample_mean"]].round(3).to_string(index=False))
    print("\nSHAP ilk 10:\n", imp.head(10).to_string(index=False))
    print("\nMann-Whitney (ilk 10):\n", st.head(10).round(4).to_string(index=False))
    print(f"\n[✓] Çıktılar: {OUT}  grafikler: {FIG}")


if __name__ == "__main__":
    main()
