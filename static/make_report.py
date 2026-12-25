"""Rapor şablonunu sonuç dosyalarıyla doldurur (hiçbir sayı elle yazılmaz).

Kullanım:
  python make_report.py --sablon ..\\rapor\\BMT440_Rapor_Sablon.md --results results --out ..\\rapor\\BMT440_Rapor.md
Çıktı: BMT440_Rapor.md (+ pandoc varsa BMT440_Rapor.docx), şekiller rapor\\sekiller\\ altına kopyalanır.

Şablondaki yer tutucular:
  {{anahtar}}                    report_numbers.json'daki tekil değer (ör. {{n_malware}})
  {{anahtar|pct}}                yüzde olarak (0.87 -> %87,3)
  {{m:SET:MODEL:ölçüt}}          metrics_summary.csv (ör. {{m:e_all:XGB:f1_mean}})
  {{pair:MODEL:SET1:SET2:alan}}  paired_tests.csv (dF1_mean, p_corrected, t_corrected, share_set1_better)
  {{sig:MODEL:SET1:SET2}}        eşli testin sözel sonucu ("anlamlı değil (p = 0,41)" gibi)
  {{stat:SKOR:alan}}             d_scores_mannwhitney_bootstrap.csv (median_malware, p_value, ...)
  {{abl:SET:MODEL:SKOR}}         ablation.csv ΔF1
  {{shaprank:ÖZELLİK}}           shap_D_rank.csv sırası
  {{temporal:alan}}              temporal_split.csv
  {{ctrl:n}}                     kontrol koşusu sayısı (features_D_controls.csv)
  {{best_D_shap}}                SHAP'ta en üst sıradaki D özelliği
  {{TABLO:ad}}                   hazır tablo: metrics, paired, stats, ablation, obf, family, monkey
  {{SEKIL:ad|başlık}}            results/figNN_ad.png
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess

import pandas as pd

SET_AD = {"a_static": "(a) statik", "b_dynamic": "(b) dinamik", "c_static+dyn": "(c) a+b doğrudan",
          "d_D_only": "(d) yalnız D1–D5", "e_all": "(e) c+d (hepsi)", "f_static+D": "(f) statik+D"}


def tr(x, nd=3):
    """Türkçe ondalık (virgül)."""
    if x is None or (isinstance(x, float) and x != x):
        return "–"
    if isinstance(x, (int,)) or (isinstance(x, float) and float(x).is_integer()):
        return f"{int(x):,}".replace(",", ".")
    return f"{x:.{nd}f}".replace(".", ",")


def p_tr(p):
    if p is None or p != p:
        return "–"
    if p < 1e-16:
        return "< 10⁻¹⁶"
    if p < 0.001:
        m, e = f"{p:.1e}".split("e")
        return f"{m.replace('.', ',')}×10^{int(e)}^"
    return tr(p, 3)


def md_table(df):
    cols = list(df.columns)
    L = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        L.append("| " + " | ".join(str(v) for v in r.values) + " |")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sablon", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--monkey", help="monkey_impact.py çıktı dizini (isteğe bağlı)")
    a = ap.parse_args()
    R = a.results
    N = json.load(open(os.path.join(R, "report_numbers.json"), encoding="utf-8"))
    if os.path.exists(os.path.join(R, "ek_numbers.json")):  # ek_metrikler.py çıktısı (AUC, taban çizgileri)
        N.update(json.load(open(os.path.join(R, "ek_numbers.json"), encoding="utf-8")))
    if os.path.exists(os.path.join(R, "elestiri_numbers.json")):  # ek_elestiri.py çıktısı
        N.update(json.load(open(os.path.join(R, "elestiri_numbers.json"), encoding="utf-8")))
    rd = lambda n: pd.read_csv(os.path.join(R, n)) if os.path.exists(os.path.join(R, n)) else pd.DataFrame()
    M, P, S, A = rd("metrics_summary.csv"), rd("paired_tests.csv"), rd("d_scores_mannwhitney_bootstrap.csv"), rd("ablation.csv")
    SH, T, C = rd("shap_D_rank.csv"), rd("temporal_split.csv"), rd("features_D_controls.csv")
    O, F = rd("obfuscated_packed_subset.csv"), rd("family_distribution.csv")
    if len(SH):
        SH = SH.rename(columns={SH.columns[0]: "feature"})
    out_dir = os.path.dirname(os.path.abspath(a.out))
    fig_dir = os.path.join(out_dir, "sekiller")
    os.makedirs(fig_dir, exist_ok=True)
    missing = []

    def pair_row(mo, s1, s2):
        r = P[(P.model == mo) & (P.set1 == s1) & (P.set2 == s2)]
        return r.iloc[0] if len(r) else None

    def table(name):
        if name == "metrics" and len(M):
            d = M.copy()
            d["Set"] = d.feature_set.map(SET_AD).fillna(d.feature_set)
            for k in ("accuracy", "precision", "recall", "f1"):
                d[k.capitalize()] = [f"{tr(m)} ± {tr(s)}" for m, s in zip(d[f"{k}_mean"], d[f"{k}_std"])]
            d["Eğitim (sn)"] = d.train_s_mean.map(lambda v: tr(v, 2))
            d["Tahmin (ms/APK)"] = d.test_ms_per_apk_mean.map(lambda v: tr(v, 3))
            d = d.rename(columns={"model": "Model", "n_features": "Özellik"})
            return md_table(d[["Set", "Model", "Özellik", "Accuracy", "Precision", "Recall", "F1", "TN", "FP", "FN", "TP",
                               "Eğitim (sn)", "Tahmin (ms/APK)"]])
        if name == "paired" and len(P):
            d = pd.DataFrame({"Model": P.model, "Karşılaştırma": [f"{SET_AD.get(x, x)} − {SET_AD.get(y, y)}" for x, y in zip(P.set1, P.set2)],
                              "ΔF1 (ort. ± std)": [f"{tr(m, 4)} ± {tr(s, 4)}" for m, s in zip(P.dF1_mean, P.dF1_std)],
                              "İlki daha iyi (fold payı)": P.share_set1_better.map(lambda v: tr(v, 2)),
                              "t (düzeltilmiş)": P.t_corrected.map(lambda v: tr(v, 2)),
                              "p": P.p_corrected.map(p_tr)})
            return md_table(d)
        if name == "stats" and len(S):
            d = pd.DataFrame({"Skor": S.score, "Medyan (M)": S.median_malware.map(lambda v: tr(v, 3)),
                              "Medyan (B)": S.median_benign.map(lambda v: tr(v, 3)), "U": S.U.map(lambda v: tr(int(round(v)))),
                              "p": S.p_value.map(p_tr),
                              "Ort. farkı (M − B) %95 GA": [f"[{tr(l, 3)}; {tr(h, 3)}]" for l, h in zip(S.mean_diff_ci95_low, S.mean_diff_ci95_high)]})
            return md_table(d)
        if name == "ablation" and len(A):
            d = pd.DataFrame({"Set": A.feature_set.map(SET_AD).fillna(A.feature_set), "Model": A.get("model", ""),
                              "Çıkarılan": A.removed, "F1 tam": A.f1_full.map(lambda v: tr(v, 4)),
                              "F1 çıkarılmış": A.f1_without.map(lambda v: tr(v, 4)), "ΔF1": A.delta_f1.map(lambda v: tr(v, 4))})
            return md_table(d)
        if name == "obf" and len(O):
            d = pd.DataFrame({"Alt küme": O.subset, "Set": O.feature_set.map(SET_AD).fillna(O.feature_set),
                              "Model": O.get("model", ""), "n (malware)": [f"{a_} ({b_})" for a_, b_ in zip(O.n_apk, O.n_malware)],
                              "F1": O.f1_mean.map(lambda v: tr(v, 4)), "Recall": O.recall_mean.map(lambda v: tr(v, 3)),
                              "Precision": O.precision_mean.map(lambda v: tr(v, 3))})
            return md_table(d)
        if name == "family" and len(F):
            d = F.sort_values("n", ascending=False).head(15).rename(columns={"family": "Aile", "n": "APK"})
            return md_table(d)
        if name == "monkey" and a.monkey and os.path.exists(os.path.join(a.monkey, "monkey_impact.csv")):
            m = pd.read_csv(os.path.join(a.monkey, "monkey_impact.csv"))
            d = pd.DataFrame({"Set": m.feature_set.map(SET_AD).fillna(m.feature_set), "Model": m.model,
                              "Hata mal. (etk./etkmez.)": [f"{tr(x)} / {tr(y)}" for x, y in zip(m.hata_etk_mal, m.hata_etkmez_mal)],
                              "Hata ben. (etk./etkmez.)": [f"{tr(x)} / {tr(y)}" for x, y in zip(m.hata_etk_ben, m.hata_etkmez_ben)],
                              "F1": m.f1_gozlenen.map(tr), "Üst sınır (eşit)": m.dF1_UB_esit.map(lambda v: tr(v, 3)),
                              "Üst sınır (tam)": m.dF1_UB_tam.map(lambda v: tr(v, 3))})
            return md_table(d)
        if name == "rq3":
            Q = rd("rq3_subset_paired.csv")
            if len(Q):
                d = pd.DataFrame({"Karşılaştırma": [f"{SET_AD.get(x, x)} − {SET_AD.get(y, y)}" for x, y in zip(Q.set1, Q.set2)],
                                  "Alt küme": Q.subset, "n (malware)": [f"{a_} ({b_})" for a_, b_ in zip(Q.n_apk, Q.n_malware)],
                                  "ΔF1": Q.dF1.map(lambda v: tr(v, 4)),
                                  "%95 GA": [f"[{tr(l, 4)}; {tr(h, 4)}]" for l, h in zip(Q.ci95_low, Q.ci95_high)]})
                return md_table(d)
        missing.append(f"TABLO:{name}")
        return f"**[EKSİK TABLO: {name}]**"

    def fig(name, cap):
        hits = sorted(glob.glob(os.path.join(R, f"fig*_{name}.png")))
        if not hits:
            missing.append(f"SEKIL:{name}")
            return f"**[EKSİK ŞEKİL: {name}]**"
        dst = os.path.join(fig_dir, os.path.basename(hits[0]))
        shutil.copyfile(hits[0], dst)
        return f"![{cap}](sekiller/{os.path.basename(hits[0])}){{width=95%}}"

    def repl(m):
        key = m.group(1).strip()
        try:
            if key.startswith("TABLO:"):
                return table(key[6:])
            if key.startswith("SEKIL:"):
                n, _, cap = key[6:].partition("|")
                return fig(n.strip(), cap.strip())
            if key.startswith("m:"):
                _, s, mo, k = key.split(":")
                r = M[(M.feature_set == s) & (M.model == mo)]
                return tr(float(r.iloc[0][k]))
            if key.startswith("pair:"):
                _, mo, s1, s2, k = key.split(":")
                r = pair_row(mo, s1, s2)
                v = float(r[k])
                return p_tr(v) if k.startswith("p_") else tr(v, 4 if k.startswith("dF1") else 2)
            if key.startswith("sig:"):
                _, mo, s1, s2 = key.split(":")
                r = pair_row(mo, s1, s2)
                p, d = float(r.p_corrected), float(r.dF1_mean)
                yon = "yüksek" if d > 0 else "düşük"
                if p < 0.05:
                    return f"istatistiksel olarak anlamlı biçimde {yon} (ΔF1 = {tr(d, 4)}, p = {p_tr(p)})"
                return f"istatistiksel olarak anlamlı bir fark gösterilemedi (ΔF1 = {tr(d, 4)}, p = {p_tr(p)})"
            if key.startswith("stat:"):
                _, sc, k = key.split(":")
                r = S[S.score == sc].iloc[0]
                return p_tr(float(r[k])) if k == "p_value" else tr(float(r[k]), 3)
            if key.startswith("abl:"):
                _, s, mo, sc = key.split(":")
                r = A[(A.feature_set == s) & (A.removed == sc) & ((A.model == mo) if "model" in A else True)]
                return tr(float(r.iloc[0].delta_f1), 4)
            if key.startswith("shaprank:"):
                f = key.split(":", 1)[1]
                return tr(int(SH[SH.feature == f].iloc[0].rank_among_all_features))
            if key == "best_D_shap":
                r = SH.sort_values("rank_among_all_features").iloc[0]
                return f"`{r.feature}` (tüm özellikler içinde {int(r.rank_among_all_features)}.)"
            if key.startswith("temporal:"):
                k = key.split(":", 1)[1]
                v = T.iloc[0][k]
                return str(v) if isinstance(v, str) else tr(float(v))
            if key == "best_overall":
                r = M.sort_values("f1_mean", ascending=False).iloc[0]
                return f"{SET_AD.get(r.feature_set, r.feature_set)} kümesinde {r.model} ile ({tr(r.f1_mean)})"
            if key.startswith("obf:"):
                _, sub = key.split(":")
                d = O[O.subset == sub]
                parts = []
                for mo in sorted(d.model.unique()):
                    dd = d[d.model == mo]
                    parts.append(f"{mo}: " + ", ".join(f"{SET_AD.get(x, x)} {tr(v, 3)}" for x, v in zip(dd.feature_set, dd.f1_mean)))
                n = int(d.n_apk.iloc[0]) if len(d) else 0
                return f"{n} APK; " + "; ".join(parts)
            if key.startswith("MD:"):
                # Başka bir betiğin ürettiği Markdown tablosu (ör. Nisa'nın maliyet_tablosu.md); başlık satırları atlanır
                path = key[3:]
                if not os.path.isabs(path):
                    path = os.path.join(os.path.dirname(os.path.abspath(a.sablon)), path)
                lines = [l for l in open(path, encoding="utf-8").read().splitlines() if l.startswith("|")]
                return "\n".join(lines)
            if key == "rq3_ozet":
                Q = rd("rq3_subset_paired.csv")
                q = Q[(Q.set1 == "e_all") & (Q.set2 == "c_static+dyn")]
                tum = q[q.subset == "tum_veri"].dF1.iloc[0]
                pos = q[(q.subset != "tum_veri") & (q.ci95_low > 0)]
                big = q[(q.subset != "tum_veri") & (q.dF1 > tum)]
                txt = (f"Tüm veride (e)−(c) ΔF1 = {tr(tum, 4)}. {len(q) - 1} alt kümenin {len(big)} tanesinde ΔF1 tüm verideki değerden büyük, "
                       f"ancak güven aralığı 0'ın tamamen üstünde olan alt küme sayısı {len(pos)}")
                return txt + (" (" + ", ".join(pos.subset) + ")." if len(pos) else ". Yani obfuscated/packed örneklerde avantajın arttığı istatistiksel olarak gösterilemedi.")
            if key.startswith("SURE:"):
                # N6 süre deneyi (Nisa: sure_deneyi_ozet.csv). Süre başına medyan ve ok sayısı; elle sayı yok.
                path = key[5:]
                if not os.path.isabs(path):
                    path = os.path.join(os.path.dirname(os.path.abspath(a.sablon)), path)
                D = pd.read_csv(path)
                rows = []
                for d, g in D.groupby("duration_s"):
                    rows.append({"Süre (sn)": int(d), "Koşu (ok)": f"{len(g)} ({int((g.status == 'ok').sum())})",
                                 "Ağ host sayısı (medyan)": tr(float(g.net_hosts.median()), 1),
                                 "pcap MB (medyan)": tr(float(g.pcap_kb.median()) / 1024, 2),
                                 "Dosya olayı (medyan)": tr(float(g.file_events.median()), 1),
                                 "Bellek taraması tavanda": f"{int((g.mem_truncated_last == True).sum())}/{int(g.mem_truncated_last.notna().sum())}"})
                return md_table(pd.DataFrame(rows))
            if key == "VAKALAR":
                V = rd("shap_cases.csv")
                if not len(V):
                    raise KeyError("shap_cases.csv")
                parts = []
                for c, g in V.groupby("case"):
                    g = g.sort_values("rank")
                    dd = g[g.is_D]
                    dtxt = ", ".join(f"`{f}` = {tr(float(v), 3)} (SHAP {tr(float(sh), 3)})" for f, v, sh in zip(dd.feature, dd.value, dd.shap)) or "ilk 10'da D özelliği yok"
                    top = ", ".join(f"`{f}`" for f in g.feature.head(3))
                    pkg = g.package.iloc[0] if "package" in g and isinstance(g.package.iloc[0], str) else ""
                    fam = str(g.family.iloc[0])
                    fam = "aile etiketi yok, paket adıyla gruplandı" if fam.startswith("pkg:") else fam
                    parts.append(f"**Vaka {c} — {fam}** (`{str(g.sha256.iloc[0])[:12]}`{', ' + pkg if pkg else ''}). "
                                 f"Karara en çok katkı veren üç özellik: {top}. İlk 10 içindeki uyuşmazlık özellikleri: {dtxt}.\n\n"
                                 + fig(f"shap_case{c}", f"Şekil 6.{6 + int(c)} — Vaka {c}: örnek bazlı SHAP katkıları."))
                return "\n\n".join(parts)
            if key == "stat_sig":
                d = S[S.p_value < 0.05]
                return ", ".join(d.score) if len(d) else "hiçbiri"
            if key == "stat_nonsig":
                d = S[~(S.p_value < 0.05)]
                return ", ".join(d.score) if len(d) else "hiçbiri"
            if key == "abl_maxabs":
                return tr(float(A.delta_f1.abs().max()), 4)
            if key == "monkey_ub":
                m = pd.read_csv(os.path.join(a.monkey, "monkey_impact.csv"))
                return tr(float(m[m.feature_set == "e_all"].dF1_UB_esit.max()), 3)
            if key == "ctrl:n":
                return tr(len(C))
            if key == "n_features_total":
                return tr(int(M[M.feature_set == "e_all"].n_features.iloc[0]))
            k, _, fmt = key.partition("|")
            v = N[k]
            if fmt == "pct":
                return "%" + tr(100 * float(v), 1)
            if isinstance(v, dict):
                return ", ".join(f"{kk}: {vv}" for kk, vv in v.items())
            return tr(v) if isinstance(v, (int, float)) else str(v)
        except Exception as e:  # noqa: BLE001
            missing.append(f"{key} ({e.__class__.__name__})")
            return f"**[EKSİK: {key}]**"

    txt = open(a.sablon, encoding="utf-8").read()
    txt = re.sub(r"\{\{(.+?)\}\}", repl, txt)
    txt = txt.replace("{{URETIM}}", "")
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(txt)
    print(f"Yazıldı: {a.out}")
    if missing:
        print("Doldurulamayan yer tutucular:", *sorted(set(missing)), sep="\n  ")
    if shutil.which("pandoc"):
        docx = os.path.splitext(a.out)[0] + ".docx"
        subprocess.run(["pandoc", os.path.basename(a.out), "-o", os.path.basename(docx), "--resource-path=."],
                       cwd=out_dir, check=False)
        print(f"Yazıldı: {docx}")


if __name__ == "__main__":
    main()
