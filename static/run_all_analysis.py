# -*- coding: utf-8 -*-
"""
run_all_analysis.py  (BMT-440, Görev I5 + I6) — TEK KOMUT

    python run_all_analysis.py --root "<veri kökü>" --out results

Sıfırdan hepsini üretir (hiçbir sayı elle girilmez):
  1. runs_table.csv            (load_runs, I1)
  2. features_D.csv / features_net.csv   (dyn_features, I3–I4)
  3. features_static.csv       (data\\static\\*.json'dan)
  4. ML: 4 özellik seti × {RandomForest, XGBoost}, gruplu 5-fold × 5 seed CV
       metrics_folds.csv, metrics_summary.csv, fig*_cm_*.png, fig*_f1_by_set.png
       oof_predictions.csv (her APK'nın her seed'deki test tahmini)
  5. Eğriler: XGBoost tur başına logloss (train/val), RF OOB hata – ağaç sayısı
  6. Temporal split (VT first_submission; TESSERACT tarzı ek analiz)
  7. I6: SHAP, ablation (D1..D5 tek tek), obfuscated/packed alt küme,
     Mann-Whitney U + bootstrap GA, aile ve özellik dağılımı grafikleri
  8. REPORT_NUMBERS.md: rapora girecek bütün sayılar, hangi dosyadan geldikleriyle

Yöntem dayanakları:
  * Gruplu CV, ilişkili örnekler train/test'e bölünmez: Arp et al., "Dos and Don'ts of
    Machine Learning in Computer Security", USENIX Security 2022 (P1 sampling bias /
    data snooping); StratifiedGroupKFold (scikit-learn).
  * Temporal değerlendirme: Pendlebury et al., "TESSERACT", USENIX Security 2019.
  * RandomForest: Breiman 2001; OOB hata: Breiman 1996/2001.
  * XGBoost: Chen & Guestrin, KDD 2016.
  * SHAP: Lundberg & Lee, NeurIPS 2017 (TreeExplainer: Lundberg et al., Nat. Mach. Intell. 2020).
  * Mann-Whitney U: Mann & Whitney 1947. Bootstrap GA: Efron 1979 (yüzdelik yöntemi).
  * Metrikler: Accuracy, Precision, Recall, F1 (pozitif sınıf = malware).
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import warnings

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from load_runs import load_runs, summary as runs_summary          # noqa: E402
from dyn_features import compute_features                         # noqa: E402

warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", category=FutureWarning)

SEEDS = [440, 441, 442, 443, 444]        # 5 seed (proje seed'i 440'tan başlayarak)
N_FOLDS = 5
D_KEYS = ["D1", "D2", "D3", "D4", "D5"]

# Hiperparametreler: kütüphane varsayılanlarına yakın, ayar yapılmadı (ayar yapmak
# için iç içe CV gerekirdi; küçük veri setinde aşırı uyum riskini azaltmak için sabit).
RF_PARAMS = dict(n_estimators=500, n_jobs=-1, class_weight="balanced")
XGB_PARAMS = dict(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.9,
                  colsample_bytree=0.9, eval_metric="logloss", n_jobs=-1, tree_method="hist")
MIN_DF = 2   # ikili statik özellik (izin/action) en az 2 APK'da görülmeli (seyreklik filtresi)

FIG = {"n": 0}


def fig_name(out, slug):
    FIG["n"] += 1
    return os.path.join(out, f"fig{FIG['n']:02d}_{slug}.png")


def log(msg):
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


# =================================================================== özellikler
def static_features(runs):
    """data\\static\\<sha>.json -> sayısal tablo (izinler ikili + özet sayılar)."""
    recs, perm_lists, act_lists = [], {}, {}
    for _, r in runs.iterrows():
        p = r.get("static_json")
        if not isinstance(p, str) or not p or not os.path.exists(p):
            continue
        with open(p, encoding="utf-8") as f:
            st = json.load(f)
        sha = r["sha256"]
        perm_lists[sha] = st.get("permissions", [])
        act_lists[sha] = st.get("receiver_actions", [])
        nc = st.get("n_components", {})
        dex = st.get("dex", {})
        ns = st.get("network_static", {})
        ob = st.get("obfuscation", {})
        api = st.get("api", {}).get("present", {})
        rec = {
            "sha256": sha,
            "s_n_permissions": len(perm_lists[sha]),
            "s_n_activities": nc.get("activities", 0), "s_n_services": nc.get("services", 0),
            "s_n_receivers": nc.get("receivers", 0), "s_n_providers": nc.get("providers", 0),
            "s_n_receiver_actions": len(act_lists[sha]),
            "s_dex_count": dex.get("count", 0), "s_dex_strings": dex.get("n_strings", 0),
            "s_dex_classes": dex.get("n_classes", 0), "s_dex_method_refs": dex.get("n_method_refs", 0),
            "s_n_native_libs": st.get("native", {}).get("n_libs", 0),
            "s_n_assets": st.get("files", {}).get("n_assets", 0),
            "s_n_code_files": len(st.get("files", {}).get("code_files", [])),
            "s_n_urls": len(ns.get("urls", [])), "s_n_domains": len(ns.get("domains", [])),
            "s_n_ips_public": len(ns.get("ips_public", [])),
            "s_min_sdk": st.get("min_sdk"), "s_target_sdk": st.get("target_sdk"),
            "s_short_class_ratio": ob.get("short_class_ratio"),
            "s_single_letter_pkg_ratio": ob.get("single_letter_pkg_segment_ratio"),
            "s_missing_component_ratio": ob.get("missing_component_ratio"),
            "s_assets_dex_like": len(ob.get("assets_dex_like", [])),
            "s_assets_high_entropy": len(ob.get("assets_high_entropy", [])),
            "s_packer_hits": len(ob.get("packer_hits", [])),
            "s_app_class_missing": int(bool(ob.get("application_class_missing_in_dex"))),
            "flag_obfuscated": int(bool(ob.get("flag_obfuscated"))),
            "flag_packed": int(bool(ob.get("flag_packed"))),
        }
        ak = ob.get("apkid") or {}
        if ak.get("ok"):  # APKiD (bellekten) — beratta söz verilen packer/obfuscator tespiti
            cats = ak.get("categories") or {}
            rec.update({"apkid_packed": int(bool(ak.get("packed"))), "apkid_obfuscated": int(bool(ak.get("obfuscated"))),
                        "s_apkid_anti_vm": len(cats.get("anti_vm", [])), "s_apkid_anti_debug": len(cats.get("anti_debug", [])),
                        "s_apkid_manipulator": len(cats.get("manipulator", [])), "s_apkid_packer": len(cats.get("packer", [])),
                        "s_apkid_protector": len(cats.get("protector", [])), "s_apkid_obfuscator": len(cats.get("obfuscator", []))})
        for k, v in api.items():
            rec[f"s_api_{k}"] = int(bool(v))
        recs.append(rec)
    df = pd.DataFrame(recs)
    if df.empty:
        return df
    # ikili izin ve manifest action özellikleri (MIN_DF filtresiyle)
    for prefix, lists in (("perm_", perm_lists), ("ract_", act_lists)):
        cnt = {}
        for l in lists.values():
            for x in set(l):
                cnt[x] = cnt.get(x, 0) + 1
        keep = sorted(k for k, v in cnt.items() if v >= MIN_DF)
        mat = pd.DataFrame([{f"{prefix}{k}": int(k in set(lists[s])) for k in keep} for s in df.sha256],
                           index=df.index)
        df = pd.concat([df, mat], axis=1)
    return df


def feature_sets(table):
    cols = list(table.columns)
    static = [c for c in cols if c.startswith(("s_", "perm_", "ract_"))]
    dcols = [c for c in cols if c.split("_")[0] in D_KEYS and c in (
        "D1", "D1_ratio", "D1_net", "D1_mem", "D1_ip_nodns", "D2", "D3", "D3_growth", "D3_kb_t170",
        "D4", "D4_ratio", "D4_urls", "D4_ips", "D5")]
    # NOT: hits_t* (bellek taraması hit sayısı) model özelliği DEĞİL. run_one.py'de
    # SCAN_MAX_HITS=3000 tavanı var; snapshot'ların önemli kısmı tavana dayanıyor ve
    # tavana dayanma oranı sınıflar arasında farklı (benign daha sık) -> doygun ve
    # sınıfa bağlı yanlı bir sayı olurdu. Yalnızca string İÇERİĞİ (URL/alan) kullanılır.
    dynamic = [c for c in ("n_dyn_domains", "n_dyn_domains_net", "n_dyn_domains_mem",
                           "n_mem_urls", "n_mem_ips", "D2_writable_code", "D2_dex_jar_apk", "D2_so",
                           "D3_t060", "D3_t120", "D3_t170", "D5_n_receiver_lists", "D5_n_dyn_actions",
                           "observed_s", "n_errors") if c in cols]
    net = [c for c in cols if c.startswith("net_")]
    # Beratta söz verilen 5 küme (a–e) + ek olarak statik+D (f).
    # RQ2: uyuşmazlık (d, e) doğrudan birleştirmeye (c = a+b) göre avantaj sağlıyor mu?
    return {
        "a_static": static,
        "b_dynamic": dynamic + net,              # ağ da çalışma anı gözlemidir (pcap)
        "c_static+dyn": static + dynamic + net,  # doğrudan birleştirme (a+b)
        "d_D_only": dcols,                       # yalnız uyuşmazlık skorları
        "e_all": static + dynamic + net + dcols, # c + d
        "f_static+D": static + dcols,            # ek: statiğe yalnız D eklemek
    }, dcols


# =================================================================== modeller
def make_model(name, seed):
    if name == "RF":
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.impute import SimpleImputer
        from sklearn.pipeline import make_pipeline
        return make_pipeline(SimpleImputer(strategy="median", keep_empty_features=True),
                             RandomForestClassifier(random_state=seed, **RF_PARAMS))
    from xgboost import XGBClassifier
    return XGBClassifier(random_state=seed, **XGB_PARAMS)   # NaN'ı kendisi işler


def run_cv(X, y, groups, model_name, seeds=SEEDS):
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
    from sklearn.model_selection import StratifiedGroupKFold
    rows, oof = [], []
    cm_total = np.zeros((2, 2), dtype=int)
    for seed in seeds:
        cv = StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=seed)
        for fold, (tr, te) in enumerate(cv.split(X, y, groups)):
            m = make_model(model_name, seed)
            t0 = time.perf_counter(); m.fit(X.iloc[tr], y[tr]); t_tr = time.perf_counter() - t0
            t0 = time.perf_counter(); proba = m.predict_proba(X.iloc[te])[:, 1]; t_te = time.perf_counter() - t0
            pred = (proba >= 0.5).astype(int)
            cm_total += confusion_matrix(y[te], pred, labels=[0, 1])
            rows.append({"seed": seed, "fold": fold, "n_train": len(tr), "n_test": len(te),
                         "accuracy": accuracy_score(y[te], pred),
                         "precision": precision_score(y[te], pred, zero_division=0),
                         "recall": recall_score(y[te], pred, zero_division=0),
                         "f1": f1_score(y[te], pred, zero_division=0),
                         "train_s": t_tr, "test_s": t_te, "test_ms_per_apk": 1000 * t_te / max(1, len(te))})
            oof.append(pd.DataFrame({"idx": te, "seed": seed, "proba": proba, "pred": pred}))
    return pd.DataFrame(rows), cm_total, pd.concat(oof, ignore_index=True)


def plot_cm(cm, title, path):
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(3.6, 3.2), dpi=150)
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]}", ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=11)
    ax.set_xticks([0, 1], ["benign", "malware"]); ax.set_yticks([0, 1], ["benign", "malware"])
    ax.set_xlabel("Tahmin"); ax.set_ylabel("Gerçek"); ax.set_title(title, fontsize=9)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)


# =================================================================== eğriler
def curves(X, y, groups, out):
    import matplotlib.pyplot as plt
    from sklearn.model_selection import StratifiedGroupKFold
    from xgboost import XGBClassifier
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.impute import SimpleImputer
    tr, te = next(StratifiedGroupKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEEDS[0]).split(X, y, groups))
    m = XGBClassifier(random_state=SEEDS[0], **XGB_PARAMS)
    m.fit(X.iloc[tr], y[tr], eval_set=[(X.iloc[tr], y[tr]), (X.iloc[te], y[te])], verbose=False)
    ev = m.evals_result()
    tr_l, va_l = ev["validation_0"]["logloss"], ev["validation_1"]["logloss"]
    pd.DataFrame({"round": range(1, len(tr_l) + 1), "train_logloss": tr_l, "val_logloss": va_l}) \
        .to_csv(os.path.join(out, "curve_xgb_logloss.csv"), index=False)
    fig, ax = plt.subplots(figsize=(5, 3.2), dpi=150)
    ax.plot(tr_l, label="train"); ax.plot(va_l, label="validation")
    ax.set_xlabel("Boosting turu"); ax.set_ylabel("Log loss"); ax.legend()
    ax.set_title("XGBoost tur başına kayıp (e_all, seed 440 fold 0)", fontsize=9)
    fig.tight_layout(); fig.savefig(fig_name(out, "xgb_logloss_curve")); plt.close(fig)

    Xi = SimpleImputer(strategy="median", keep_empty_features=True).fit_transform(X)
    rf = RandomForestClassifier(random_state=SEEDS[0], oob_score=True, warm_start=True,
                                n_jobs=-1, class_weight="balanced")
    pts = []
    for n in [25, 50, 75, 100, 150, 200, 300, 400, 500]:
        rf.set_params(n_estimators=n)
        rf.fit(Xi, y)
        pts.append({"n_trees": n, "oob_error": 1 - rf.oob_score_})
    pts = pd.DataFrame(pts)
    pts.to_csv(os.path.join(out, "curve_rf_oob.csv"), index=False)
    fig, ax = plt.subplots(figsize=(5, 3.2), dpi=150)
    ax.plot(pts.n_trees, pts.oob_error, marker="o")
    ax.set_xlabel("Ağaç sayısı"); ax.set_ylabel("OOB hata"); ax.set_title("RandomForest OOB hata – ağaç sayısı (e_all)", fontsize=9)
    fig.tight_layout(); fig.savefig(fig_name(out, "rf_oob_curve")); plt.close(fig)


# =================================================================== temporal
def temporal_split(table, X, y, best_model, out):
    """Malware zamana göre: eski %70 train, yeni %30 test; benign grupları rastgele %70/%30."""
    from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
    t = pd.to_datetime(table["first_submission"], errors="coerce")
    mal = np.where((y == 1) & t.notna().values)[0]
    if len(mal) < 20:
        return None
    order = mal[np.argsort(t.values[mal])]
    cut = int(0.7 * len(order))
    mal_tr, mal_te = order[:cut], order[cut:]
    cutoff = t.values[order[cut]]
    ben = np.where(y == 0)[0]
    rng = np.random.default_rng(SEEDS[0])
    bgroups = table["group"].values[ben]
    ug = np.unique(bgroups); rng.shuffle(ug)
    tr_g = set(ug[: int(0.7 * len(ug))])
    ben_tr = ben[[g in tr_g for g in bgroups]]; ben_te = ben[[g not in tr_g for g in bgroups]]
    tr = np.concatenate([mal_tr, ben_tr]); te = np.concatenate([mal_te, ben_te])
    m = make_model(best_model, SEEDS[0]); m.fit(X.iloc[tr], y[tr])
    pred = m.predict(X.iloc[te])
    res = {"cutoff_first_submission": str(pd.Timestamp(cutoff).date()), "n_train": len(tr), "n_test": len(te),
           "n_mal_train": len(mal_tr), "n_mal_test": len(mal_te),
           "accuracy": accuracy_score(y[te], pred), "precision": precision_score(y[te], pred, zero_division=0),
           "recall": recall_score(y[te], pred, zero_division=0), "f1": f1_score(y[te], pred, zero_division=0)}
    pd.DataFrame([res]).to_csv(os.path.join(out, "temporal_split.csv"), index=False)
    return res


# =================================================================== I6
def stats_tests(table, out, n_boot=10000):
    """Malware vs benign D dağılımları: Mann-Whitney U (iki yönlü) + medyan farkı için bootstrap %95 GA."""
    from scipy.stats import mannwhitneyu
    rng = np.random.default_rng(SEEDS[0])
    rows = []
    for d in D_KEYS + ["D1_ratio", "D4_ratio", "D3_growth"]:
        if d not in table:
            continue
        a = table.loc[table.label == 1, d].dropna().values.astype(float)
        b = table.loc[table.label == 0, d].dropna().values.astype(float)
        if len(a) < 3 or len(b) < 3:
            continue
        u, p = mannwhitneyu(a, b, alternative="two-sided")
        diffs = [np.median(rng.choice(a, len(a))) - np.median(rng.choice(b, len(b))) for _ in range(n_boot)]
        mean_diffs = [rng.choice(a, len(a)).mean() - rng.choice(b, len(b)).mean() for _ in range(n_boot)]
        rows.append({"score": d, "n_malware": len(a), "n_benign": len(b),
                     "median_malware": np.median(a), "median_benign": np.median(b),
                     "mean_malware": a.mean(), "mean_benign": b.mean(),
                     "U": u, "p_value": p, "effect_r_rank_biserial": 1 - 2 * u / (len(a) * len(b)),
                     "median_diff_ci95_low": np.percentile(diffs, 2.5), "median_diff_ci95_high": np.percentile(diffs, 97.5),
                     "mean_diff_ci95_low": np.percentile(mean_diffs, 2.5), "mean_diff_ci95_high": np.percentile(mean_diffs, 97.5)})
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(out, "d_scores_mannwhitney_bootstrap.csv"), index=False)
    return df


def plot_distributions(table, out):
    import matplotlib.pyplot as plt
    ds = [d for d in D_KEYS if d in table and table[d].notna().any()]
    if ds:
        fig, axes = plt.subplots(1, len(ds), figsize=(2.3 * len(ds), 3), dpi=150)
        axes = np.atleast_1d(axes)
        for ax, d in zip(axes, ds):
            data = [table.loc[table.label == 0, d].dropna(), table.loc[table.label == 1, d].dropna()]
            ax.boxplot(data, tick_labels=["benign", "malware"], showfliers=True)
            ax.set_title(d, fontsize=9); ax.set_yscale("symlog")
        fig.suptitle("D skorlarının sınıflara göre dağılımı (symlog)", fontsize=9)
        fig.tight_layout(); fig.savefig(fig_name(out, "d_score_distributions")); plt.close(fig)
    fam = table.loc[table.label == 1, "family"].value_counts()
    if len(fam):
        fam.to_csv(os.path.join(out, "family_distribution.csv"), header=["n"])
        fig, ax = plt.subplots(figsize=(6, max(2.5, 0.22 * len(fam))), dpi=150)
        fam.iloc[::-1].plot.barh(ax=ax); ax.set_xlabel("APK sayısı")
        ax.set_title("Malware aile dağılımı (ok koşular)", fontsize=9)
        fig.tight_layout(); fig.savefig(fig_name(out, "family_distribution")); plt.close(fig)
    netc = [c for c in ("net_connection_established", "net_data_sent", "net_connection_established_nonwl",
                        "net_data_sent_nonwl") if c in table]
    if netc:
        share = table.groupby("label")[netc].mean().T
        share.columns = ["benign" if c == 0 else "malware" for c in share.columns]
        share.to_csv(os.path.join(out, "net_flags_by_class.csv"))
        fig, ax = plt.subplots(figsize=(6, 3), dpi=150)
        share.plot.bar(ax=ax); ax.set_ylabel("APK oranı"); ax.set_ylim(0, 1)
        ax.set_title("Bağlantı kuruldu mu / veri gönderildi mi", fontsize=9)
        plt.xticks(rotation=20, ha="right", fontsize=7)
        fig.tight_layout(); fig.savefig(fig_name(out, "net_flags_by_class")); plt.close(fig)


def shap_analysis(X, y, model_name, out, meta=None):
    import matplotlib.pyplot as plt
    import shap
    m = make_model(model_name, SEEDS[0]); m.fit(X, y)
    if model_name == "RF":
        imp, rf = m.steps[0][1], m.steps[-1][1]
        Xs = pd.DataFrame(imp.transform(X), columns=X.columns, index=X.index)
        sv = shap.TreeExplainer(rf).shap_values(Xs)
        sv = sv[1] if isinstance(sv, list) else (sv[:, :, 1] if np.ndim(sv) == 3 else sv)
    else:
        Xs = X
        sv = shap.TreeExplainer(m).shap_values(Xs)
    mean_abs = pd.Series(np.abs(sv).mean(0), index=X.columns).sort_values(ascending=False)
    mean_abs.to_csv(os.path.join(out, "shap_mean_abs.csv"), header=["mean_abs_shap"])
    mean_abs.rank(ascending=False).loc[[c for c in mean_abs.index if c.split("_")[0] in D_KEYS]] \
        .to_csv(os.path.join(out, "shap_D_rank.csv"), header=["rank_among_all_features"])
    plt.figure()
    shap.summary_plot(sv, Xs, show=False, max_display=20)
    plt.title(f"SHAP özet ({model_name}, e_all)", fontsize=9)
    plt.tight_layout(); plt.savefig(fig_name(out, "shap_summary"), dpi=150); plt.close()
    if meta is not None:
        shap_cases(sv, Xs, y, meta, model_name, out)
    return mean_abs


N_CASES = 3   # berat: "en az 3 zararlı örnek için okunabilir vaka açıklaması"


def shap_cases(sv, Xs, y, meta, model_name, out):
    """Örnek bazlı SHAP (RQ4). Vaka seçimi kuralı (elle seçim yok): malware içinde D özelliklerinin
    toplam pozitif SHAP katkısı en yüksek N_CASES örnek, her aileden en fazla bir tane."""
    import matplotlib.pyplot as plt
    dmask = np.array([c.split("_")[0] in D_KEYS for c in Xs.columns])
    dpos = np.clip(sv[:, dmask], 0, None).sum(1)
    order = [i for i in np.argsort(-dpos) if y[i] == 1 and dpos[i] > 0]
    rows, seen = [], set()
    for i in order:
        fam = meta.iloc[i]["family"]
        if fam in seen:
            continue
        seen.add(fam)
        top = np.argsort(-np.abs(sv[i]))[:10]
        for r, j in enumerate(top, 1):
            rows.append({"case": len(seen), "sha256": meta.iloc[i]["sha256"], "family": fam,
                         "package": meta.iloc[i].get("package", ""), "rank": r, "feature": Xs.columns[j],
                         "value": Xs.iloc[i, j], "shap": sv[i, j], "is_D": bool(dmask[j]),
                         "D_shap_sum_pos": dpos[i]})
        fig, ax = plt.subplots(figsize=(6, 3.2), dpi=150)
        vals = sv[i, top][::-1]
        labels = [f"{Xs.columns[j]} = {Xs.iloc[i, j]:.3g}" for j in top][::-1]
        ax.barh(range(len(top)), vals, color=["#c0392b" if v > 0 else "#2e86c1" for v in vals])
        ax.set_yticks(range(len(top))); ax.set_yticklabels(labels, fontsize=6)
        ax.axvline(0, color="k", lw=0.5); ax.set_xlabel("SHAP (malware yönüne +)")
        ax.set_title(f"Vaka {len(seen)}: {fam} ({str(meta.iloc[i]['sha256'])[:12]}), {model_name}", fontsize=8)
        fig.tight_layout(); fig.savefig(fig_name(out, f"shap_case{len(seen)}")); plt.close(fig)
        if len(seen) >= N_CASES:
            break
    pd.DataFrame(rows).to_csv(os.path.join(out, "shap_cases.csv"), index=False)


# =================================================================== ana akış
def main():
    ap = argparse.ArgumentParser(description="BMT-440 tek komut analiz")
    ap.add_argument("--root", help="veri kökü (runs\\ ve data\\)")
    ap.add_argument("--features-only", action="store_true",
                    help="yalnızca özellik tablolarını üret (Nisa'nın PC'si için; ML yok)")
    ap.add_argument("--from-features", metavar="KLASOR",
                    help="özellikleri yeniden hesaplama; bu klasördeki features_all.csv + runs_table.csv ile ML yap")
    ap.add_argument("--out", default="results")
    ap.add_argument("--skip-shap", action="store_true")
    ap.add_argument("--quick", action="store_true", help="tek seed (deneme için)")
    a = ap.parse_args()
    out = a.out
    os.makedirs(out, exist_ok=True)
    seeds = SEEDS[:1] if a.quick else SEEDS
    numbers = {"generated_at": dt.datetime.now().isoformat(timespec="seconds"), "root": a.root,
               "n_seeds": len(seeds), "seeds": seeds}

    if not a.root and not a.from_features:
        ap.error("--root ya da --from-features gerekli")
    if a.from_features:
        log(f"Özellikler hazır tablodan okunuyor: {a.from_features}")
        table = pd.read_csv(os.path.join(a.from_features, "features_all.csv"))
        runs = pd.read_csv(os.path.join(a.from_features, "runs_table.csv"))
        numbers["root"] = f"(from-features) {a.from_features}"
        import shutil
        for f in ("runs_table.csv", "runs_table_excluded.csv", "features_D.csv", "features_net.csv",
                  "features_static.csv", "features_D_controls.csv", "d3_baseline.csv", "memory_baseline.json",
                  "d1_domain_prevalence.csv"):
            src = os.path.join(a.from_features, f)
            if os.path.exists(src) and os.path.abspath(src) != os.path.abspath(os.path.join(out, f)):
                shutil.copy(src, out)
        return run_models(table, runs, numbers, out, seeds, a)

    log("1/8 Koşu tablosu (I1)")
    runs, ex = load_runs(a.root)
    runs.to_csv(os.path.join(out, "runs_table.csv"), index=False)
    ex.to_csv(os.path.join(out, "runs_table_excluded.csv"), index=False)
    print(runs_summary(runs, ex))

    log("2/8 D1–D5 ve ağ özellikleri (I3, I4)")
    fD, fN = compute_features(a.root, out)

    log("3/8 Statik özellikler")
    fS = static_features(runs)
    fS.to_csv(os.path.join(out, "features_static.csv"), index=False)

    # ---- birleşik tablo: yalnızca statik JSON'u olan koşular (tüm setler aynı satırlarda)
    keep_runs = runs[["sha256", "label", "group", "family", "first_submission", "observed_s", "n_errors",
                      "scan_capped_any"]]
    fNn = fN.drop(columns=["label", "group"], errors="ignore").add_prefix("net_").rename(columns={"net_sha256": "sha256"})
    table = keep_runs.merge(fD.drop(columns=["label", "group", "family"], errors="ignore"), on="sha256", how="left") \
                     .merge(fNn, on="sha256", how="left")
    if not fS.empty:
        table = table.merge(fS, on="sha256", how="inner")
    else:
        table = table.iloc[0:0]
    table = table[table.label.isin([0, 1])].reset_index(drop=True)
    table.to_csv(os.path.join(out, "features_all.csv"), index=False)
    if a.features_only:
        log(f"Özellik tabloları yazıldı ({len(table)} satır). --features-only: ML atlandı.")
        return 0
    return run_models(table, runs, numbers, out, seeds, a)


# Eşli karşılaştırma (RQ2). Tekrarlı k-fold'da fold sonuçları bağımsız olmadığı için
# düzeltilmiş yeniden örnekleme t-testi kullanılır: Nadeau & Bengio (2003), Machine
# Learning 52(3); Bouckaert & Frank (2004) tekrarlı CV uyarlaması.
# t = ort(Δ) / sqrt((1/J + n_test/n_train) * var(Δ)), J = seed×fold, sd = J−1.
PAIRS = [("e_all", "c_static+dyn"), ("d_D_only", "b_dynamic"), ("c_static+dyn", "a_static"),
         ("e_all", "a_static"), ("f_static+D", "a_static")]


def paired_tests(folds_df, out):
    from scipy.stats import t as tdist
    rows = []
    for mname in sorted(folds_df.model.unique()):
        for s1, s2 in PAIRS:
            a = folds_df[(folds_df.feature_set == s1) & (folds_df.model == mname)].set_index(["seed", "fold"])
            b = folds_df[(folds_df.feature_set == s2) & (folds_df.model == mname)].set_index(["seed", "fold"])
            j = a.index.intersection(b.index)
            if len(j) < 3:
                continue
            d = (a.loc[j, "f1"] - b.loc[j, "f1"]).values
            J = len(d)
            ratio = float((a.loc[j, "n_test"] / a.loc[j, "n_train"]).mean())
            var = d.var(ddof=1)
            denom = np.sqrt((1.0 / J + ratio) * var) if var > 0 else np.nan
            tval = d.mean() / denom if denom and not np.isnan(denom) else np.nan
            p = float(2 * tdist.sf(abs(tval), J - 1)) if not np.isnan(tval) else np.nan
            rows.append({"model": mname, "set1": s1, "set2": s2, "n_pairs": J, "dF1_mean": d.mean(),
                         "dF1_std": d.std(ddof=1), "share_set1_better": float((d > 0).mean()),
                         "t_corrected": tval, "p_corrected": p})
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(out, "paired_tests.csv"), index=False)
    return df.to_dict("records")



def subset_mask(table, flag):
    if flag == "tum_veri":
        return np.ones(len(table), bool)
    if flag == "any_obf_or_packed":
        return ((table.flag_obfuscated == 1) | (table.flag_packed == 1)).values
    if flag == "apkid_any":
        return ((table.apkid_packed == 1) | (table.apkid_obfuscated == 1)).values
    return (table[flag] == 1).values


def rq3_bootstrap(oof_df, table, flags, model, out, n_boot=2000, pairs=(("e_all", "c_static+dyn"), ("e_all", "a_static"))):
    """RQ3: RQ2 karşılaştırmasının alt kümelerde tekrarı. ΔF1 = F1(set1) − F1(set2), aynı APK'lar ve
    aynı OOF tahminleri; %95 GA APK'lar üzerinde eşli bootstrap (Efron 1979), seed'ler ortalaması."""
    rng = np.random.default_rng(440)
    rows = []
    for s1, s2 in pairs:
        P = {}
        for sn in (s1, s2):
            o = oof_df[(oof_df.feature_set == sn) & (oof_df.model == model)]
            P[sn] = o.pivot_table(index="idx", columns="seed", values="pred").sort_index()
        idx_all = P[s1].index.intersection(P[s2].index)
        lab = table.label.values
        for flag in ["tum_veri"] + list(flags):
            m = subset_mask(table, flag)
            ids = np.array([i for i in idx_all if m[i]])
            if len(ids) < 10 or len(set(lab[ids])) < 2:
                continue
            A, B, Y = P[s1].loc[ids].values, P[s2].loc[ids].values, lab[ids][:, None]

            def f1(pred, yy):
                tp = ((pred == 1) & (yy == 1)).sum(0); fp = ((pred == 1) & (yy == 0)).sum(0)
                fn = ((pred == 0) & (yy == 1)).sum(0)
                return np.mean(np.where(2 * tp + fp + fn > 0, 2 * tp / np.maximum(2 * tp + fp + fn, 1), 0))
            d0 = f1(A, Y) - f1(B, Y)
            bs = []
            for _ in range(n_boot):
                k = rng.integers(0, len(ids), len(ids))
                bs.append(f1(A[k], Y[k]) - f1(B[k], Y[k]))
            lo, hi = np.percentile(bs, [2.5, 97.5])
            rows.append({"set1": s1, "set2": s2, "subset": flag, "n_apk": len(ids), "n_malware": int(Y.sum()),
                         "f1_set1": f1(A, Y), "f1_set2": f1(B, Y), "dF1": d0, "ci95_low": lo, "ci95_high": hi})
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(out, "rq3_subset_paired.csv"), index=False)
    return df.to_dict("records")



def run_models(table, runs, numbers, out, seeds, a):
    # Kontrol APK'ları (data/meta/controls.txt -> features_D_controls.csv) modele GİRMEZ:
    # yalnız taban (D3/bellek) çıkarımı ve doğrulama için kullanılır (hocanın 5. maddesi).
    cpath = os.path.join(out, "features_D_controls.csv")
    if os.path.exists(cpath):
        ctrl = set(pd.read_csv(cpath, usecols=["sha256"]).sha256)
        n0 = len(table)
        table = table[~table.sha256.isin(ctrl)].reset_index(drop=True)
        runs = runs[~runs.sha256.isin(ctrl)].reset_index(drop=True)
        numbers["n_controls_excluded"] = n0 - len(table)
        numbers["n_controls"] = len(ctrl)
    n_mal, n_ben = int((table.label == 1).sum()), int((table.label == 0).sum())
    numbers.update({"n_ok_runs": len(runs), "n_model_rows": len(table), "n_malware": n_mal, "n_benign": n_ben,
                    "benign_malware_ratio": (n_ben / n_mal) if n_mal else None,
                    "n_groups_malware": int(table.loc[table.label == 1, "group"].nunique()),
                    "n_groups_benign": int(table.loc[table.label == 0, "group"].nunique()),
                    "n_excluded_no_static": int(len(runs[runs.label.isin([0, 1])]) - len(table)),
                    "scan_capped_share_malware": float(table.loc[table.label == 1, "scan_capped_any"].mean()) if n_mal else None,
                    "scan_capped_share_benign": float(table.loc[table.label == 0, "scan_capped_any"].mean()) if n_ben else None})
    # Temiz başlangıç yöntemi ve UI sürücüsü dağılımı (raporun yöntem bölümü için; meta.json'dan sayılır)
    rr = runs[runs.sha256.isin(table.sha256)]
    for col in ("reset_method", "ui_driver", "launch"):
        if col in rr.columns:
            numbers[f"counts_{col}"] = {str(k or "yok"): int(v) for k, v in rr[col].fillna("").value_counts().items()}
    log(f"Model tablosu: {len(table)} satır (malware {n_mal}, benign {n_ben})")

    plot_distributions(table, out)

    if n_mal < N_FOLDS or n_ben < N_FOLDS or table["group"].nunique() < 2 * N_FOLDS:
        msg = ("ML atlandı: her sınıftan en az 5 örnek ve yeterli grup gerekiyor "
               f"(malware={n_mal}, benign={n_ben}, grup={table['group'].nunique()}). "
               "Benign koşular ve statik JSON'lar geldiğinde aynı komutu tekrar çalıştırın.")
        log(msg)
        numbers["ml_skipped"] = msg
        write_numbers(numbers, out)
        return 0

    sets, dcols = feature_sets(table)
    y = table.label.values.astype(int)
    groups = table.group.values

    log("4/8 ML: %d set × 2 model" % len(sets) + " × gruplu 5-fold × %d seed" % len(seeds))
    all_folds, summary_rows, oof_all = [], [], []
    for sname, cols in sets.items():
        if not cols:
            continue
        X = table[cols].apply(pd.to_numeric, errors="coerce")
        for mname in ("RF", "XGB"):
            t0 = time.time()
            folds, cm, oof = run_cv(X, y, groups, mname, seeds)
            folds.insert(0, "model", mname); folds.insert(0, "feature_set", sname)
            all_folds.append(folds)
            oof["feature_set"], oof["model"] = sname, mname
            oof_all.append(oof)
            s = {"feature_set": sname, "model": mname, "n_features": len(cols)}
            for k in ("accuracy", "precision", "recall", "f1", "train_s", "test_s", "test_ms_per_apk"):
                s[f"{k}_mean"] = folds[k].mean(); s[f"{k}_std"] = folds[k].std()
            s.update({"TN": cm[0, 0], "FP": cm[0, 1], "FN": cm[1, 0], "TP": cm[1, 1]})
            summary_rows.append(s)
            plot_cm(cm, f"{sname} / {mname} (toplam, {len(seeds)}×{N_FOLDS} fold)", fig_name(out, f"cm_{sname}_{mname}"))
            log(f"   {sname:12s} {mname:3s} F1={s['f1_mean']:.3f}±{s['f1_std']:.3f} ({time.time()-t0:.0f} sn)")
    folds_df = pd.concat(all_folds, ignore_index=True)
    folds_df.to_csv(os.path.join(out, "metrics_folds.csv"), index=False)
    summ = pd.DataFrame(summary_rows)
    summ.to_csv(os.path.join(out, "metrics_summary.csv"), index=False)
    oof_df = pd.concat(oof_all, ignore_index=True)
    oof_df["sha256"] = table.sha256.values[oof_df.idx]
    oof_df["label"] = y[oof_df.idx]
    oof_df.to_csv(os.path.join(out, "oof_predictions.csv"), index=False)
    numbers["paired"] = paired_tests(folds_df, out)

    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(6, 3.2), dpi=150)
    piv = summ.pivot(index="feature_set", columns="model", values="f1_mean")
    err = summ.pivot(index="feature_set", columns="model", values="f1_std")
    piv.plot.bar(yerr=err, ax=ax, capsize=3); ax.set_ylabel("F1 (ort. ± std)"); ax.set_ylim(0, 1.05)
    ax.set_title("Özellik setlerine göre F1", fontsize=9); plt.xticks(rotation=0, fontsize=7)
    fig.tight_layout(); fig.savefig(fig_name(out, "f1_by_set")); plt.close(fig)

    best = summ[summ.feature_set == "e_all"].sort_values("f1_mean", ascending=False).iloc[0]
    best_model = best["model"]
    numbers["best_model_on_e_all"] = best_model

    log("5/8 Eğriler (XGB loss, RF OOB)")
    Xall = table[sets["e_all"]].apply(pd.to_numeric, errors="coerce")
    curves(Xall, y, groups, out)

    log("6/8 Temporal split (ek analiz)")
    numbers["temporal"] = temporal_split(table, Xall, y, best_model, out)

    log("7/8 I6: ablation, obfuscated/packed alt küme, istatistik")
    abl = []
    base_f1 = None
    for sname in ("e_all", "f_static+D"):
        cols = sets[sname]
        f_base = summ[(summ.feature_set == sname) & (summ.model == best_model)]["f1_mean"].iloc[0]
        for d in D_KEYS:
            drop = [c for c in cols if c == d or c.startswith(d + "_")]
            if not drop:
                continue
            Xd = table[[c for c in cols if c not in drop]].apply(pd.to_numeric, errors="coerce")
            f, _, _ = run_cv(Xd, y, groups, best_model, seeds)
            abl.append({"feature_set": sname, "model": best_model, "removed": d, "removed_cols": ";".join(drop),
                        "f1_full": f_base, "f1_without": f["f1"].mean(), "f1_without_std": f["f1"].std(),
                        "delta_f1": f_base - f["f1"].mean()})
            log(f"   {sname} −{d}: ΔF1={f_base - f['f1'].mean():+.4f}")
    abl = pd.DataFrame(abl)
    abl.to_csv(os.path.join(out, "ablation.csv"), index=False)
    if len(abl):
        fig, ax = plt.subplots(figsize=(5, 3), dpi=150)
        abl.pivot(index="removed", columns="feature_set", values="delta_f1").plot.bar(ax=ax)
        ax.axhline(0, color="k", lw=0.6); ax.set_ylabel("F1 düşüşü (tam − çıkarılmış)")
        ax.set_title(f"Ablation ({best_model})", fontsize=9); plt.xticks(rotation=0)
        fig.tight_layout(); fig.savefig(fig_name(out, "ablation")); plt.close(fig)

    # obfuscated/packed alt küme: aynı OOF tahminlerinden alt kümeye ait F1
    from sklearn.metrics import f1_score, recall_score, precision_score
    sub = []
    flags = ["flag_obfuscated", "flag_packed", "any_obf_or_packed"]
    if "apkid_packed" in table.columns and table.apkid_packed.notna().any():
        flags += ["apkid_packed", "apkid_obfuscated", "apkid_any"]
    for flag in flags:
        if flag == "any_obf_or_packed":
            mask = (table.flag_obfuscated == 1) | (table.flag_packed == 1)
        elif flag == "apkid_any":
            mask = (table.apkid_packed == 1) | (table.apkid_obfuscated == 1)
        else:
            mask = table[flag] == 1
        idx = set(np.where(mask.values)[0])
        for sname in ("a_static", "c_static+dyn", "e_all", "f_static+D"):
            o = oof_df[(oof_df.feature_set == sname) & (oof_df.model == best_model) & oof_df.idx.isin(idx)]
            if o.empty or o.label.nunique() < 2:
                sub.append({"subset": flag, "feature_set": sname, "n_apk": len(idx), "note": "tek sınıf / boş"})
                continue
            per_seed = o.groupby("seed").apply(lambda g: pd.Series({
                "f1": f1_score(g.label, g.pred, zero_division=0),
                "recall": recall_score(g.label, g.pred, zero_division=0),
                "precision": precision_score(g.label, g.pred, zero_division=0)}), include_groups=False)
            sub.append({"subset": flag, "feature_set": sname, "model": best_model, "n_apk": len(idx),
                        "n_malware": int(table.label.values[list(idx)].sum()),
                        "f1_mean": per_seed.f1.mean(), "f1_std": per_seed.f1.std(),
                        "recall_mean": per_seed.recall.mean(), "precision_mean": per_seed.precision.mean()})
    sub = pd.DataFrame(sub)
    sub.to_csv(os.path.join(out, "obfuscated_packed_subset.csv"), index=False)
    numbers["rq3"] = rq3_bootstrap(oof_df, table, flags, best_model, out)

    st = stats_tests(table, out)

    if not a.skip_shap:
        log("8/8 SHAP")
        try:
            shap_analysis(Xall, y, best_model, out, meta=table[[c for c in ("sha256", "family", "package") if c in table.columns]])
        except Exception as e:
            log(f"SHAP hatası: {e}")
            numbers["shap_error"] = str(e)

    numbers["metrics_summary"] = summ.round(4).to_dict(orient="records")
    numbers["ablation"] = abl.round(4).to_dict(orient="records") if len(abl) else []
    numbers["obf_subset"] = sub.round(4).to_dict(orient="records") if len(sub) else []
    numbers["stats"] = st.round(6).to_dict(orient="records") if len(st) else []
    write_numbers(numbers, out)
    log(f"BİTTİ. Çıktılar: {os.path.abspath(out)}")
    return 0


def write_numbers(numbers, out):
    with open(os.path.join(out, "report_numbers.json"), "w", encoding="utf-8") as f:
        json.dump(numbers, f, indent=1, ensure_ascii=False, default=str)
    L = ["# Rapor sayıları (otomatik üretildi — elle değiştirmeyin)", "",
         f"Üretim: {numbers.get('generated_at')}  ·  Veri kökü: `{numbers.get('root')}`", ""]
    for k in ("n_ok_runs", "n_model_rows", "n_malware", "n_benign", "benign_malware_ratio",
              "n_groups_malware", "n_groups_benign", "n_excluded_no_static", "scan_capped_share_malware",
              "scan_capped_share_benign", "n_controls", "n_controls_excluded", "counts_reset_method", "counts_ui_driver", "counts_launch",
              "best_model_on_e_all"):
        if k in numbers:
            L.append(f"- **{k}**: {numbers[k]}")
    if numbers.get("ml_skipped"):
        L += ["", f"> {numbers['ml_skipped']}"]
    if numbers.get("metrics_summary"):
        L += ["", f"## Metrikler (gruplu {N_FOLDS}-fold × {numbers.get('n_seeds')} seed, ort. ± std) — metrics_summary.csv", "",
              "| Set | Model | Acc | Prec | Rec | F1 | Train (sn) | Test (ms/APK) | TN | FP | FN | TP |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in numbers["metrics_summary"]:
            L.append(f"| {r['feature_set']} | {r['model']} | {r['accuracy_mean']:.3f}±{r['accuracy_std']:.3f} | "
                     f"{r['precision_mean']:.3f}±{r['precision_std']:.3f} | {r['recall_mean']:.3f}±{r['recall_std']:.3f} | "
                     f"{r['f1_mean']:.3f}±{r['f1_std']:.3f} | {r['train_s_mean']:.2f} | {r['test_ms_per_apk_mean']:.3f} | "
                     f"{r['TN']} | {r['FP']} | {r['FN']} | {r['TP']} |")
    if numbers.get("temporal"):
        t = numbers["temporal"]
        L += ["", f"## Temporal split — temporal_split.csv", "",
              f"Kesim tarihi {t['cutoff_first_submission']}; F1={t['f1']:.3f}, Recall={t['recall']:.3f}, "
              f"Precision={t['precision']:.3f} (train {t['n_train']}, test {t['n_test']})"]
    if numbers.get("ablation"):
        L += ["", "## Ablation — ablation.csv", "", "| Set | Çıkarılan | F1 tam | F1 çıkarılmış | ΔF1 |", "|---|---|---|---|---|"]
        for r in numbers["ablation"]:
            L.append(f"| {r['feature_set']} | {r['removed']} | {r['f1_full']:.4f} | {r['f1_without']:.4f} | {r['delta_f1']:+.4f} |")
    if numbers.get("obf_subset"):
        L += ["", "## Obfuscated/packed alt küme — obfuscated_packed_subset.csv", "",
              "| Alt küme | Set | n | F1 |", "|---|---|---|---|"]
        for r in numbers["obf_subset"]:
            f1 = r.get("f1_mean")
            L.append(f"| {r['subset']} | {r['feature_set']} | {r['n_apk']} | {f1 if f1 is None or f1 != f1 else round(f1, 4)} |")
    if numbers.get("stats"):
        L += ["", "## Malware vs benign D skorları — d_scores_mannwhitney_bootstrap.csv", "",
              "| Skor | Medyan M | Medyan B | U | p | Ort. farkı %95 GA |", "|---|---|---|---|---|---|"]
        for r in numbers["stats"]:
            L.append(f"| {r['score']} | {r['median_malware']:.3g} | {r['median_benign']:.3g} | {r['U']:.0f} | "
                     f"{fmt_p(r['p_value'])} | [{r['mean_diff_ci95_low']:.3g}, {r['mean_diff_ci95_high']:.3g}] |")
    if numbers.get("rq3"):
        L += ["", "## RQ3 — alt kümelerde eşli ΔF1 (bootstrap %95 GA) — rq3_subset_paired.csv", "",
              "| Set 1 − Set 2 | Alt küme | n (malware) | F1 set1 | F1 set2 | ΔF1 | %95 GA |", "|---|---|---|---|---|---|---|"]
        for r in numbers["rq3"]:
            L.append(f"| {r['set1']} − {r['set2']} | {r['subset']} | {r['n_apk']} ({r['n_malware']}) | {r['f1_set1']:.4f} | "
                     f"{r['f1_set2']:.4f} | {r['dF1']:+.4f} | [{r['ci95_low']:+.4f}, {r['ci95_high']:+.4f}] |")
    if numbers.get("paired"):
        L += ["", "## Eşli karşılaştırma (RQ2) — paired_tests.csv (Nadeau & Bengio düzeltmeli t-testi)", "",
              "| Model | Set 1 | Set 2 | ΔF1 ort. ± std | Set 1 daha iyi (fold payı) | t | p |", "|---|---|---|---|---|---|---|"]
        for r in numbers["paired"]:
            L.append(f"| {r['model']} | {r['set1']} | {r['set2']} | {r['dF1_mean']:+.4f} ± {r['dF1_std']:.4f} | "
                     f"{r['share_set1_better']:.2f} | {r['t_corrected']:.2f} | {fmt_p(r['p_corrected'])} |")
    with open(os.path.join(out, "REPORT_NUMBERS.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


def fmt_p(p):
    """p değeri; kayan nokta alt taşmasında 0 yerine '< 1e-16' yazılır."""
    if p is None or p != p:
        return "–"
    return "< 1e-16" if p < 1e-16 else f"{p:.2e}"


if __name__ == "__main__":
    sys.exit(main())
