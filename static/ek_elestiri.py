#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ek_elestiri.py — Eleştiri raporundaki (17 Ara) maddeler için YENİ KOŞU GEREKTİRMEYEN ek analizler.

Girdi : ozellik_paketi (features_all.csv, runs_table.csv, runs_table_excluded.csv, features_D_controls.csv)
        <results>/metrics_summary.csv, curve_rf_oob.csv, curve_xgb_logloss.csv
Çıktı : <results>/elestiri/ altında CSV'ler + elestiri_numbers.json (make_report.py okur) + EL_*.md tablolar.

Model ayarı, eşik ya da özellik seçimi test sonuçlarına bakılarak DEĞİŞTİRİLMEZ. Tüm deneyler aşağıda
önceden sabitlenmiş tanımlarla, ana analizle aynı protokolde (StratifiedGroupKFold 5 × seed 440–444,
aynı RF/XGB parametreleri) yapılır. Sonuçlar duyarlılık analizi olarak raporlanır.

1) RQ1 düzeltmesi: Holm (1979) çoklu karşılaştırma düzeltmesi; etki büyüklüğü olarak olasılık üstünlüğü
   PS = U / (n_M · n_B) = P(X_M > X_B) + 0,5·P(eşit) (McGraw & Wong 1992; Vargha & Delaney 2000, A12) ve
   rank-biserial r = 2·PS − 1 (Kerby 2014). Fark yönü her zaman Malware − Benign.
   D1_ratio için 0/0 duyarlılığı: yalnız dinamik alanı olan APK'lar (n_dyn_domains > 0).
   D4_ratio için tavan duyarlılığı: yalnız bellek taraması tavana dayanmayan APK'lar (scan_capped_any == 0).
2) Kestirme (shortcut) testi (Arp vd. 2022, "spurious correlations"): eleştiride adı geçen derleme/kaynak
   özellikleri çıkarılır: s_target_sdk, s_min_sdk, s_apkid_manipulator, ract_androidx.* .
   (a), (e), (f) kümeleri bu özellikler olmadan yeniden değerlendirilir.
3) Yıl eşleştirme: yalnız ilk görülme yılı ≥ 2025 olan APK'lar (benign'in %98'i bu aralıkta).
   (a), (d), (e) kümeleri bu alt veride yeniden değerlendirilir.
4) Zamansal bölme tüm kümeler × iki model (ana analizdeki temporal_split ile aynı bölme:
   malware ilk görülme tarihine göre eski %70 / yeni %30; benign aile grupları seed 440 ile rastgele %70/%30).
5) Ablation RF ile de (ana analiz yalnız XGB).
6) Eşli testler (Nadeau & Bengio 2003): kestirmesiz (e) − (a), yıl eşleşmeli (e) − (a).
7) Sayım tabloları: dışlanan koşular (kaynak × durum), aile etiketi kaynağı, OOB–CV karşılaştırması,
   XGBoost doğrulama kaybının en düşük olduğu tur.
Kullanım: python3 ek_elestiri.py --features <ozellik_klasoru> --results results_final
"""
import argparse, json, os, sys
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_all_analysis import feature_sets, run_cv, make_model, SEEDS, D_KEYS  # noqa: E402

SHORTCUT_EXACT = ["s_target_sdk", "s_min_sdk", "s_apkid_manipulator"]
SHORTCUT_PREFIX = ("ract_androidx.",)
YEAR_MIN = 2025


def holm(p):
    p = np.asarray(p, float); m = len(p); o = np.argsort(p)
    adj = np.empty(m); run = 0.0
    for k, i in enumerate(o):
        run = max(run, (m - k) * p[i]); adj[i] = min(1.0, run)
    return adj


def nb_test(fa, fb):
    """Nadeau & Bengio (2003) düzeltilmiş t-testi; fa, fb aynı (seed, fold) sırasında fold sonuçları."""
    from scipy.stats import t as tdist
    m = fa.merge(fb, on=["seed", "fold"], suffixes=("_a", "_b"))
    d = (m.f1_a - m.f1_b).values
    J = len(d); r = float((m.n_test_a / m.n_train_a).mean())
    var = d.var(ddof=1)
    if var == 0:
        return float(d.mean()), 1.0
    t = d.mean() / np.sqrt((1 / J + r) * var)
    return float(d.mean()), float(2 * tdist.sf(abs(t), J - 1))


def evaluate(X, y, groups, mname, seeds):
    from sklearn.metrics import roc_auc_score
    f, _, oof = run_cv(X, y, groups, mname, seeds)
    auc = np.mean([roc_auc_score(y[g.idx.values], g.proba.values) for _, g in oof.groupby("seed")])
    return f, dict(f1_mean=f.f1.mean(), f1_std=f.f1.std(), precision_mean=f.precision.mean(),
                   recall_mean=f.recall.mean(), auc_mean=auc)


def tr(x, nd=3):
    return f"{x:.{nd}f}".replace(".", ",").replace("-", "−")


def md(df):
    cols = list(df.columns)
    out = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    out += ["| " + " | ".join(str(v) for v in row) + " |" for row in df.values]
    return "\n".join(out) + "\n"


AD = {"a_static": "(a) statik", "b_dynamic": "(b) dinamik", "c_static+dyn": "(c) statik+dinamik",
      "d_D_only": "(d) yalnız D", "e_all": "(e) hepsi", "f_static+D": "(f) statik+D"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--skip-ml", action="store_true")
    a = ap.parse_args()
    F, R = a.features, a.results
    OUT = os.path.join(R, "elestiri"); os.makedirs(OUT, exist_ok=True)
    N = {}

    table = pd.read_csv(os.path.join(F, "features_all.csv"))
    runs = pd.read_csv(os.path.join(F, "runs_table.csv"))
    ctrl = set(pd.read_csv(os.path.join(F, "features_D_controls.csv"), usecols=["sha256"]).sha256)
    table = table[~table.sha256.isin(ctrl)].reset_index(drop=True)
    table = table.merge(runs[["sha256", "year"]], on="sha256", how="left")
    y = table.label.values.astype(int); groups = table.group.values
    sets, _ = feature_sets(table)

    # ---------------- 7) sayımlar
    ex = pd.read_csv(os.path.join(F, "runs_table_excluded.csv"))
    exc = pd.crosstab(ex.source, ex.status)
    exc.to_csv(os.path.join(OUT, "dislanan_kosular.csv"))
    for src in exc.index:
        for st in exc.columns:
            N[f"el_ex_{src}_{st}"] = int(exc.loc[src, st])
    N["el_ex_total"] = int(len(ex))
    rr = runs[~runs.sha256.isin(ctrl)]
    N["el_runs_ok_mal"] = int((rr.label == 1).sum()); N["el_runs_ok_ben"] = int((rr.label == 0).sum())
    N["el_runs_ok_ctrl"] = int(runs.sha256.isin(ctrl).sum())
    N["el_runs_ok_all"] = int(len(runs))
    N["el_no_static_mal"] = int(N["el_runs_ok_mal"] - (table.label == 1).sum())
    N["el_no_static_ben"] = int(N["el_runs_ok_ben"] - (table.label == 0).sum())
    m = table[table.label == 1]
    N["el_fam_mb"] = int(m.group.nunique() - m.group.str.startswith("mal:pkg:").sum())
    N["el_fam_pkg"] = int(m.group.str.startswith("mal:pkg:").sum())
    N["el_year_ben_ge"] = int(((table.label == 0) & (table.year >= YEAR_MIN)).sum())
    N["el_year_mal_ge"] = int(((table.label == 1) & (table.year >= YEAR_MIN)).sum())
    N["el_year_mal_min"] = str(int(m.year.min())); N["el_year_mal_max"] = str(int(m.year.max()))  # metin: yıl biçimi
    yt = pd.crosstab(table.year, table.label.map({0: "benign", 1: "malware"}))
    yt.to_csv(os.path.join(OUT, "yil_dagilimi.csv"))
    open(os.path.join(OUT, "EL_YIL.md"), "w", encoding="utf-8").write(
        md(yt.reset_index().rename(columns={"year": "İlk görülme yılı"})))

    M = pd.read_csv(os.path.join(R, "metrics_summary.csv"))
    oob = pd.read_csv(os.path.join(R, "curve_rf_oob.csv"))
    N["el_rf_oob_err_last"] = float(oob.iloc[-1, -1])
    N["el_rf_cv_err"] = float(1 - M[(M.feature_set == "e_all") & (M.model == "RF")].accuracy_mean.iloc[0])
    xl = pd.read_csv(os.path.join(R, "curve_xgb_logloss.csv"))
    vcol = [c for c in xl.columns if "val" in c.lower() or "test" in c.lower()][0]
    N["el_xgb_best_round"] = int(xl[vcol].idxmin() + 1); N["el_xgb_rounds"] = int(len(xl))
    N["el_xgb_val_min"] = float(xl[vcol].min()); N["el_xgb_val_last"] = float(xl[vcol].iloc[-1])

    # ---------------- 1) RQ1: Holm + etki büyüklüğü + duyarlılık
    from scipy.stats import mannwhitneyu
    rows = []
    def mw(name, sub=None, label=None):
        t = table if sub is None else table[sub]
        A = t.loc[t.label == 1, name].dropna().astype(float).values
        B = t.loc[t.label == 0, name].dropna().astype(float).values
        u, p = mannwhitneyu(A, B, alternative="two-sided")
        ps = u / (len(A) * len(B))
        return dict(score=label or name, n_malware=len(A), n_benign=len(B), median_M=np.median(A), median_B=np.median(B),
                    U=u, p=p, PS=ps, r_rb=2 * ps - 1, yon="M > B" if ps > 0.5 else "B > M")
    main_scores = D_KEYS + ["D1_ratio", "D4_ratio", "D3_growth"]
    for s in main_scores:
        rows.append(mw(s))
    Q = pd.DataFrame(rows); Q["p_holm"] = holm(Q.p)
    Q["anlamli_holm"] = Q.p_holm < 0.05
    sens = [mw("D1_ratio", table.n_dyn_domains.fillna(0) > 0, "D1_ratio | dinamik alan > 0"),
            mw("D4_ratio", table.scan_capped_any.fillna(1) == 0, "D4_ratio | tavana dayanmayan")]
    S = pd.DataFrame(sens)
    Q.to_csv(os.path.join(OUT, "rq1_holm_etki.csv"), index=False); S.to_csv(os.path.join(OUT, "rq1_duyarlilik.csv"), index=False)
    for _, r in Q.iterrows():
        k = r.score
        N[f"el_ps_{k}"] = float(r.PS); N[f"el_rrb_{k}"] = float(r.r_rb); N[f"el_pholm_{k}"] = float(r.p_holm)
    for _, r in S.iterrows():
        k = "D1r_dyn" if r.score.startswith("D1") else "D4r_uncapped"
        N[f"el_{k}_n"] = f"{r.n_malware}/{r.n_benign}"; N[f"el_{k}_ps"] = float(r.PS); N[f"el_{k}_p"] = float(r.p)
    N["el_holm_sig"] = ", ".join(Q[Q.anlamli_holm].score); N["el_holm_nonsig"] = ", ".join(Q[~Q.anlamli_holm].score)
    N["el_holm_lost"] = ", ".join(Q[(Q.p < 0.05) & ~Q.anlamli_holm].score) or "yok"
    N["el_dyn_empty_share"] = float((table.n_dyn_domains.fillna(0) == 0).mean())
    for lab_, ad in ((0, "ben"), (1, "mal")):
        N[f"el_net_nonwl_{ad}"] = float(table.loc[table.label == lab_, "net_connection_established_nonwl"].fillna(0).gt(0).mean())
        N[f"el_net_datasent_eq_{ad}"] = float((table.loc[table.label == lab_, "net_connection_established"].fillna(0).gt(0)
                                               == table.loc[table.label == lab_, "net_data_sent"].fillna(0).gt(0)).mean())
    ym = table.year >= YEAR_MIN
    pi_y = float(table.loc[ym, "label"].mean())
    N["el_yil_f1_trivial"] = 2 * pi_y / (1 + pi_y)

    def pfmt(p):
        if p < 1e-16:
            return "< 10⁻¹⁶"
        if p >= 1e-3:
            return tr(p)
        mant, ex = f"{p:.1e}".split("e")
        sup = str.maketrans("-0123456789", "⁻⁰¹²³⁴⁵⁶⁷⁸⁹")
        return f"{mant.replace('.', ',')}×10{str(int(ex)).translate(sup)}"
    rq = [[r.score, r.n_malware, r.n_benign, tr(r.median_M, 2), tr(r.median_B, 2), pfmt(r.p), pfmt(r.p_holm),
           tr(r.PS, 2), tr(r.r_rb, 2), r.yon] for r in Q.itertuples()]
    rq += [[r.score, r.n_malware, r.n_benign, tr(r.median_M, 2), tr(r.median_B, 2), pfmt(r.p), "—",
            tr(r.PS, 2), tr(r.r_rb, 2), r.yon] for r in S.itertuples()]
    open(os.path.join(OUT, "EL_RQ1.md"), "w", encoding="utf-8").write(md(pd.DataFrame(rq, columns=[
        "Skor", "n M", "n B", "Medyan M", "Medyan B", "p", "p (Holm)", "PS = P(M > B)", "r (rank-biserial)", "Yön"])))

    if a.skip_ml:  # yalnız istatistik/sayım: mevcut ML sayılarını koru, bunları güncelle
        jp = os.path.join(R, "elestiri_numbers.json")
        old = json.load(open(jp, encoding="utf-8")) if os.path.exists(jp) else {}
        old.update(N)
        json.dump(old, open(jp, "w", encoding="utf-8"), indent=1, ensure_ascii=False, default=float)
        return

    # ---------------- 2) Kestirme testi
    def drop_sc(cols):
        return [c for c in cols if c not in SHORTCUT_EXACT and not c.startswith(SHORTCUT_PREFIX)]
    removed = [c for c in sets["a_static"] if c not in drop_sc(sets["a_static"])]
    N["el_sc_removed_n"] = len(removed); N["el_sc_removed"] = ", ".join(f"`{c}`" for c in removed)
    res, folds = [], {}
    def run(tag, sname, cols, mask=None):
        Xs = table[cols].apply(pd.to_numeric, errors="coerce")
        yy, gg = y, groups
        if mask is not None:
            Xs, yy, gg = Xs[mask].reset_index(drop=True), y[mask], groups[mask]
        for mname in ("RF", "XGB"):
            f, s = evaluate(Xs, yy, gg, mname, SEEDS)
            folds[(tag, sname, mname)] = f
            res.append(dict(deney=tag, feature_set=sname, model=mname, n_apk=len(yy), n_malware=int(yy.sum()), **s))
            print(tag, sname, mname, {k: round(v, 3) for k, v in s.items()}, flush=True)
    for sname in ("a_static", "e_all", "f_static+D"):
        run("kestirmesiz", sname, drop_sc(sets[sname]))
    ymask = (table.year >= YEAR_MIN).values
    for sname in ("a_static", "d_D_only", "e_all"):
        run("yil_eslesmeli", sname, sets[sname], ymask)
    run("yil_eslesmeli", "a_static_kestirmesiz", drop_sc(sets["a_static"]), ymask)
    E = pd.DataFrame(res); E.to_csv(os.path.join(OUT, "kestirme_yil.csv"), index=False)
    for r in E.itertuples():
        k = f"el_{r.deney}_{r.feature_set}_{r.model}".replace("+", "_")
        N[k + "_f1"] = float(r.f1_mean); N[k + "_auc"] = float(r.auc_mean); N[k + "_rec"] = float(r.recall_mean)
    N["el_yil_n"] = int(ymask.sum()); N["el_yil_nm"] = int(y[ymask].sum())
    pt = []
    for tag, s1, s2 in (("kestirmesiz", "e_all", "a_static"), ("kestirmesiz", "f_static+D", "a_static"),
                        ("yil_eslesmeli", "e_all", "a_static")):
        for mname in ("RF", "XGB"):
            d, p = nb_test(folds[(tag, s1, mname)], folds[(tag, s2, mname)])
            pt.append(dict(deney=tag, set1=s1, set2=s2, model=mname, dF1=d, p=p))
            N[f"el_pair_{tag}_{s1}_{mname}".replace("+", "_") + "_d"] = d
            N[f"el_pair_{tag}_{s1}_{mname}".replace("+", "_") + "_p"] = p
    pd.DataFrame(pt).to_csv(os.path.join(OUT, "kestirme_yil_eslitest.csv"), index=False)
    base = M.set_index(["feature_set", "model"])
    rows = []
    for r in E.itertuples():
        b = base.loc[(r.feature_set, r.model)].f1_mean if (r.feature_set, r.model) in base.index else np.nan
        rows.append(["Kestirme özellikleri çıkarıldı" if r.deney == "kestirmesiz" else f"Yalnız yıl ≥ {YEAR_MIN}",
                     AD.get(r.feature_set, "(a) statik, kestirmesiz"), r.model, f"{r.n_apk} ({r.n_malware})",
                     tr(r.f1_mean), tr(r.auc_mean), tr(r.recall_mean), tr(b) if b == b else "—"])
    open(os.path.join(OUT, "EL_KESTIRME.md"), "w", encoding="utf-8").write(md(pd.DataFrame(rows, columns=[
        "Deney", "Küme", "Model", "APK (malware)", "F1", "ROC-AUC", "Recall", "F1 (ana analiz)"])))
    open(os.path.join(OUT, "EL_ESLI.md"), "w", encoding="utf-8").write(md(pd.DataFrame(
        [["Kestirme çıkarıldı" if r["deney"] == "kestirmesiz" else f"Yıl ≥ {YEAR_MIN}",
          f"{AD[r['set1']]} − {AD[r['set2']]}", r["model"], tr(r["dF1"], 4), pfmt(r["p"])] for r in pt],
        columns=["Deney", "Karşılaştırma", "Model", "ΔF1", "p (Nadeau–Bengio)"])))

    # ---------------- 4) Zamansal bölme: tüm kümeler
    from sklearn.metrics import f1_score, recall_score, precision_score, roc_auc_score
    t = pd.to_datetime(table["first_submission"], errors="coerce")
    mal = np.where((y == 1) & t.notna().values)[0]
    order = mal[np.argsort(t.values[mal])]; cut = int(0.7 * len(order))
    mal_tr, mal_te = order[:cut], order[cut:]
    ben = np.where(y == 0)[0]; rng = np.random.default_rng(SEEDS[0])
    bg = table["group"].values[ben]; ug = np.unique(bg); rng.shuffle(ug); trg = set(ug[: int(0.7 * len(ug))])
    ben_tr = ben[[g in trg for g in bg]]; ben_te = ben[[g not in trg for g in bg]]
    trn = np.concatenate([mal_tr, ben_tr]); tst = np.concatenate([mal_te, ben_te])
    N.update(el_tmp_ntr=len(trn), el_tmp_nte=len(tst), el_tmp_mal_tr=len(mal_tr), el_tmp_mal_te=len(mal_te),
             el_tmp_ben_tr=len(ben_tr), el_tmp_ben_te=len(ben_te), el_tmp_mal_undated=int((y == 1).sum() - len(mal)),
             el_tmp_ben_groups=len(ug))
    trows = []
    for sname, cols in sets.items():
        X = table[cols].apply(pd.to_numeric, errors="coerce")
        for mname in ("RF", "XGB"):
            f1s, aucs, recs, precs = [], [], [], []
            for sd in SEEDS:   # bölme sabit; model seed'i değişir
                mdl = make_model(mname, sd); mdl.fit(X.iloc[trn], y[trn])
                pr = mdl.predict_proba(X.iloc[tst])[:, 1]; pd_ = (pr >= 0.5).astype(int)
                f1s.append(f1_score(y[tst], pd_)); aucs.append(roc_auc_score(y[tst], pr))
                recs.append(recall_score(y[tst], pd_)); precs.append(precision_score(y[tst], pd_, zero_division=0))
            trows.append(dict(feature_set=sname, model=mname, f1=np.mean(f1s), auc=np.mean(aucs), recall=np.mean(recs),
                              precision=np.mean(precs)))
            k = f"el_tmp_{sname}_{mname}".replace("+", "_")
            N[k + "_f1"] = float(np.mean(f1s)); N[k + "_auc"] = float(np.mean(aucs)); N[k + "_rec"] = float(np.mean(recs))
    T = pd.DataFrame(trows); T.to_csv(os.path.join(OUT, "zamansal_tum_kumeler.csv"), index=False)
    open(os.path.join(OUT, "EL_ZAMANSAL.md"), "w", encoding="utf-8").write(md(pd.DataFrame(
        [[AD[r.feature_set], r.model, tr(r.f1), tr(r.auc), tr(r.precision), tr(r.recall)] for r in T.itertuples()],
        columns=["Küme", "Model", "F1", "ROC-AUC", "Precision", "Recall"])))

    # ---------------- 5) Ablation RF (XGB ana analizde)
    arows = []
    for sname in ("e_all", "f_static+D"):
        cols = sets[sname]
        fb = M[(M.feature_set == sname) & (M.model == "RF")].f1_mean.iloc[0]
        for d in D_KEYS:
            drop = [c for c in cols if c == d or c.startswith(d + "_")]
            if not drop:
                continue
            Xd = table[[c for c in cols if c not in drop]].apply(pd.to_numeric, errors="coerce")
            f, _, _ = run_cv(Xd, y, groups, "RF", SEEDS)
            arows.append(dict(feature_set=sname, model="RF", removed=d, removed_cols=";".join(drop), f1_full=fb,
                              f1_without=f.f1.mean(), delta_f1=fb - f.f1.mean()))
            print("abl RF", sname, d, round(fb - f.f1.mean(), 4), flush=True)
    A = pd.DataFrame(arows); A.to_csv(os.path.join(OUT, "ablation_rf.csv"), index=False)
    N["el_abl_rf_maxabs"] = float(A.delta_f1.abs().max())
    XA = pd.read_csv(os.path.join(R, "ablation.csv"))
    ab = []
    for r in pd.concat([XA, A]).itertuples():
        ab.append([AD[r.feature_set], r.model, r.removed, tr(r.f1_full), tr(r.f1_without), tr(r.delta_f1, 4)])
    open(os.path.join(OUT, "EL_ABLATION.md"), "w", encoding="utf-8").write(md(pd.DataFrame(ab, columns=[
        "Küme", "Model", "Çıkarılan grup", "F1 tam", "F1 çıkarılmış", "ΔF1 (tam − çıkarılmış)"])))
    json.dump(N, open(os.path.join(R, "elestiri_numbers.json"), "w", encoding="utf-8"), indent=1, ensure_ascii=False, default=float)
    print("bitti")


if __name__ == "__main__":
    main()
