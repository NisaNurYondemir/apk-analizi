# -*- coding: utf-8 -*-
"""
load_runs.py  (BMT-440, Görev I1: veri okuyucu)

Dinamik koşu çıktılarını (runs\\<sha>\\...) etiket ve grup bilgisiyle tek bir
tabloda toplar. Sonraki tüm adımlar (D1–D5, ağ özellikleri, ML) bu tabloyu
kullanır; böylece final veri geldiğinde her şey tek komutla yeniden üretilir.

Beklenen klasör yapısı (veri_ara.zip / veri_final.zip açılınca):
    <veri_kok>\\runs\\_index.csv
    <veri_kok>\\runs\\<sha256>\\meta.json, strings_t*.json, maps_t*_<pid>.txt,
                              file_events.json, broadcasts.txt, net.pcap
    <veri_kok>\\data\\meta\\vt_labels.csv           (malware + benign VT etiketleri)
    <veri_kok>\\data\\meta\\malware_candidates.csv  (MalwareBazaar 'signature' = aile)
    <veri_kok>\\data\\meta\\benign_downloads.csv    (varsa; benign paket adı)
    <veri_kok>\\data\\static\\<sha256>.json          (static_extract.py çıktısı)

Kurallar:
  * Her sha için _index.csv'deki SON satır geçerlidir (kaldığı yerden devam
    eden koşular aynı sha'yı birden çok kez yazar).
  * Yalnızca status == "ok" olanlar veri setine girer (hoca: başarısız dinamik
    analizler veri setinden çıkarılır).
  * Etiket kuralı VT eşiğine dayanır: malware >= 5 motor, benign = 0 motor
    (Zhu et al., "Measuring and Modeling the Label Dynamics of Online
    Anti-Malware Engines", USENIX Security 2020). Eşik 04_vt_label.py'de
    uygulanmış ve vt_labels.csv'deki vt_label sütununa yazılmıştır; burada
    yalnızca o sütun okunur, eşik yeniden hesaplanmaz.
  * Grup (gruplu CV için): malware -> aile (MalwareBazaar signature, yoksa
    etiketlerden bilinen aile adı), benign -> paket adı. İlişkili APK'lar
    train/test arasında bölünmesin diye (Arp et al., "Dos and Don'ts of
    Machine Learning in Computer Security", USENIX Security 2022).

Kullanım:
    python load_runs.py --root D:\\bmt440_veri
    python load_runs.py --root D:\\bmt440_veri --out results\\runs_table.csv
Başka betiklerden:
    from load_runs import load_runs
    df, excluded = load_runs(r"D:\\bmt440_veri")
"""
import argparse
import csv
import glob
import json
import os
import sys

import pandas as pd

SNAP_LABELS = ("t060", "t120", "t170")
# run_one.py'deki bellek taraması tavanı (SCAN_MAX_HITS). Bir snapshot bu sayıya
# ulaştıysa tarama erken kesilmiştir: hit sayısı doygundur, string havuzu eksiktir.
SCAN_MAX_HITS = 3000

# 12 Aralık'taki ilk pipeline testinde kullanılan 2 malware: analiz listesine
# alınmamıştı (devir raporu §4), eski pipeline sürümüyle koşuldu -> veri setine girmez.
TEST_PACKAGES = {"assuming.muslim.gave": "12 Ara pipeline test örneği",
                 "vbulletin.cp.nuts": "12 Ara pipeline test örneği"}

# Aile adlarındaki yazım farklarını birleştirmek için (ör. "Teabot" / "TeaBot",
# "android_hydra" / "Hydra"). Anahtar küçük harf, değer kanonik ad.
FAMILY_ALIASES = {
    "teabot": "TeaBot", "anatsa": "TeaBot",   # Anatsa = TeaBot (aynı aile, farklı adlandırma)
    "android_hydra": "Hydra", "hydra": "Hydra",
    "ahmyth": "AhMyth", "spymax": "SpyMax", "spynote": "SpyNote",
    "flubot": "FluBot", "sharkbot": "SharkBot", "joker": "Joker",
    "coper": "Coper", "ermac": "Ermac", "cerberus": "Cerberus",
    "anubis": "Anubis", "irata": "IRATA", "alien": "Alien",
    "octo": "Octo", "hook": "Hook", "triada": "Triada",
    "golddigger": "GoldDigger", "godfather": "GodFather",
    "vultur": "Vultur", "brata": "BRATA", "harly": "Harly",
    "chameleon": "Chameleon",
}
# Aile adı olmayan, MalwareBazaar'ın genel etiketleri
GENERIC_TAGS = {"apk", "android", "signed", "banker", "iran", "rat", "spyware",
                "trojan", "dropper", "malware", "preinstalled", "proxyware",
                "android-tv-box", "botnet", "stealer", "adware", "unsigned"}


def _norm_family(name):
    if not name:
        return ""
    key = name.strip().lower()
    return FAMILY_ALIASES.get(key, name.strip())


def _read_csv(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _last_status(index_path):
    """_index.csv: her sha için dosyadaki son satır."""
    last = {}
    for row in _read_csv(index_path):
        sha = (row.get("sha256") or "").strip().lower()
        if sha:
            last[sha] = row
    return last


def _family_from_candidate(row):
    """MalwareBazaar: önce signature, yoksa tags içinde bilinen aile adı."""
    if not row:
        return "", ""
    sig = (row.get("signature") or "").strip()
    if sig:
        return _norm_family(sig), "mb_signature"
    for t in (row.get("tags") or "").split(";"):
        t = t.strip()
        if not t or t.lower() in GENERIC_TAGS:
            continue
        if t.lower() in FAMILY_ALIASES:
            return _norm_family(t), "mb_tag"
    return "", ""


def _run_files(run_dir):
    """Bir koşu klasöründeki dosya yolları. maps her pid için ayrı dosyadır."""
    out = {}
    def p(name):
        f = os.path.join(run_dir, name)
        return f if os.path.exists(f) else ""
    out["meta_json"] = p("meta.json")
    for lab in SNAP_LABELS:
        out[f"strings_{lab}"] = p(f"strings_{lab}.json")
        maps = sorted(glob.glob(os.path.join(run_dir, f"maps_{lab}_*.txt")))
        out[f"maps_{lab}"] = ";".join(maps)          # birden çok pid -> ';' ile
        out[f"n_maps_{lab}"] = len(maps)
    out["file_events"] = p("file_events.json")
    out["broadcasts"] = p("broadcasts.txt")
    out["net_pcap"] = p("net.pcap") or p("net_pcap.json")   # v2: Işıl koşularında yalnız özet var
    return out


def load_runs(root, include_controls=False, runs_name="runs"):
    """
    Dönüş: (df, excluded)
      df       : veri setine giren koşular (status ok, etiketli, meta.json var)
      excluded : dışarıda kalanlar ve nedeni
    """
    runs_dir = os.path.join(root, runs_name)
    meta_dir = os.path.join(root, "data", "meta")
    static_dir = os.path.join(root, "data", "static")

    index = _last_status(os.path.join(runs_dir, "_index.csv"))
    if not index:
        raise FileNotFoundError(f"_index.csv bulunamadı ya da boş: {runs_dir}")

    vt = {r["sha256"].strip().lower(): r
          for r in _read_csv(os.path.join(meta_dir, "vt_labels.csv"))}
    cand = {r["sha256"].strip().lower(): r
            for r in _read_csv(os.path.join(meta_dir, "malware_candidates.csv"))}
    bdl = {}
    for r in _read_csv(os.path.join(meta_dir, "benign_downloads.csv")):
        s = (r.get("sha256") or "").strip().lower()
        if s:
            bdl[s] = r

    # data\meta\exclude.txt: "<sha256> <neden>" satırları (isteğe bağlı, elle karar listesi)
    extra_excl = {}
    ex_path = os.path.join(meta_dir, "exclude.txt")
    if os.path.exists(ex_path):
        for line in open(ex_path, encoding="utf-8"):
            parts = line.strip().split(None, 1)
            if parts and len(parts[0]) == 64:
                extra_excl[parts[0].lower()] = parts[1] if len(parts) > 1 else "exclude.txt"

    rows, excluded = [], []
    for sha, ix in index.items():
        source = (ix.get("source") or "").strip()
        status = (ix.get("status") or "").strip()
        rec = {"sha256": sha, "source": source, "status": status}

        if status != "ok":
            excluded.append({**rec, "reason": f"status={status}"})
            continue
        if source not in ("malware", "benign"):
            # hpl vb. kontrol/test koşuları (source="file") veri setine girmez
            if not include_controls:
                excluded.append({**rec, "reason": f"kontrol/test (source={source})"})
                continue

        run_dir = os.path.join(runs_dir, sha)
        files = _run_files(run_dir)
        if not files["meta_json"]:
            excluded.append({**rec, "reason": "meta.json yok (klasör eksik)"})
            continue
        try:
            with open(files["meta_json"], encoding="utf-8") as f:
                meta = json.load(f)
        except Exception as e:
            excluded.append({**rec, "reason": f"meta.json okunamadı: {e}"})
            continue
        if meta.get("status") != "ok":
            excluded.append({**rec, "reason": f"meta.status={meta.get('status')}"})
            continue

        package = meta.get("package") or meta.get("package_from_manifest") or ix.get("package") or ""
        if package in TEST_PACKAGES:
            excluded.append({**rec, "reason": TEST_PACKAGES[package]})
            continue
        if sha in extra_excl:
            excluded.append({**rec, "reason": extra_excl[sha]})
            continue

        # ---- etiket (VT) ----
        v = vt.get(sha, {})
        vt_label = (v.get("vt_label") or "").strip()
        if source == "malware":
            if vt_label != "malware":
                excluded.append({**rec, "reason": f"VT etiketi malware değil ({vt_label or 'yok'})"})
                continue
            label = 1
        elif source == "benign":
            b = bdl.get(sha, {})
            bl = vt_label or (b.get("vt_label") or "").strip()
            mal = v.get("malicious", b.get("malicious", ""))
            if bl != "benign" and str(mal).strip() != "0":
                excluded.append({**rec, "reason": f"benign ama VT 0 motor doğrulanmadı ({bl or 'yok'})"})
                continue
            label = 0
        else:
            label = -1  # kontrol

        # ---- grup ----
        if source == "malware":
            family, fam_src = _family_from_candidate(cand.get(sha))
            if not family:
                # Aile bilinmiyorsa paket adıyla grupla (en azından aynı paketin
                # sürümleri bölünmez). Bu sha'lar için VT popular_threat_label
                # kontrolü yapılmalı -> excluded değil, family_source='package'.
                family, fam_src = f"pkg:{package or sha[:12]}", "package"
            group = f"mal:{family}"
        else:
            family, fam_src = "", ""
            group = f"ben:{package or sha[:12]}"

        st = os.path.join(static_dir, f"{sha}.json")
        snaps = {s.get("label"): s for s in meta.get("snapshots", []) if isinstance(s, dict)}

        row = {
            "sha256": sha, "source": source, "label": label,
            "group": group, "family": family, "family_source": fam_src,
            "package": package,
            "vt_malicious": v.get("malicious", ""),
            "first_submission": v.get("first_submission", ""),
            "year": v.get("year", ""),
            "observed_s": meta.get("observed_s"),
            "ui_driver": meta.get("ui_driver", ""),
            "reset_method": meta.get("reset_method", ""),   # cold_wipe / snapshot_load / restart (run_one.py)
            "launch": meta.get("launch", ""),
            "n_errors": len(meta.get("errors") or []),
            "host_cpu_percent": meta.get("host_cpu_percent"),
            "host_rss_mb": meta.get("host_rss_mb"),
            "run_dir": run_dir,
            **files,
            "static_json": st if os.path.exists(st) else "",
        }
        capped = False
        for lab in SNAP_LABELS:
            s = snaps.get(lab, {})
            h = s.get("hits")
            row[f"hits_{lab}"] = h
            row[f"truncated_{lab}"] = s.get("truncated")
            c = isinstance(h, (int, float)) and h >= SCAN_MAX_HITS
            row[f"scan_capped_{lab}"] = int(c)
            capped = capped or c
        row["scan_capped_any"] = int(capped)
        rows.append(row)

    df = pd.DataFrame(rows)
    ex = pd.DataFrame(excluded, columns=["sha256", "source", "status", "reason"])
    if not df.empty:
        df = df.sort_values(["label", "group", "sha256"], ascending=[False, True, True]).reset_index(drop=True)
    return df, ex


def summary(df, ex):
    lines = []
    lines.append(f"Veri setine giren: {len(df)}")
    if not df.empty:
        for lab, name in ((1, "malware"), (0, "benign")):
            d = df[df.label == lab]
            lines.append(f"  {name}: {len(d)} APK, {d['group'].nunique()} grup")
        miss = {c: int((df[c] == "").sum()) for c in
                ("strings_t170", "maps_t170", "file_events", "broadcasts", "net_pcap", "static_json")}
        lines.append("  Eksik dosya sayıları: " + ", ".join(f"{k}={v}" for k, v in miss.items()))
        pk = df[df.family_source == "package"]
        if len(pk):
            lines.append(f"  Ailesi bilinmeyen malware (paket adıyla gruplandı): {len(pk)}")
    lines.append(f"Dışarıda kalan: {len(ex)}")
    if len(ex):
        for r, n in ex["reason"].value_counts().items():
            lines.append(f"  {n:4d}  {r}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="BMT-440 koşu tablosu (I1)")
    ap.add_argument("--root", required=True, help="runs\\ ve data\\ klasörlerini içeren veri kökü")
    ap.add_argument("--out", default=os.path.join("results", "runs_table.csv"))
    a = ap.parse_args()
    df, ex = load_runs(a.root)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    df.to_csv(a.out, index=False, encoding="utf-8")
    ex_path = os.path.splitext(a.out)[0] + "_excluded.csv"
    ex.to_csv(ex_path, index=False, encoding="utf-8")
    print(summary(df, ex))
    print(f"\nYazıldı: {a.out}\n         {ex_path}")


if __name__ == "__main__":
    sys.exit(main())
