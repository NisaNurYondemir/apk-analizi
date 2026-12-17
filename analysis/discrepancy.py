"""D1–D5 statik–çalışma anı uyuşmazlık skorları + özellik tablosu.

Tanımlar (belge §3.1; dayanaklar §3.4):
  D1  Statikte görünmeyen ağ alanları. Dd = pcap'teki DNS sorgusu / TLS SNI / HTTP Host alan adlarının
      eTLD+1'i (Mozilla PSL) + DNS'siz bağlanılan genel IP'ler; whitelist düşülür. Ds = statik string
      havuzundaki (DEX + assets + resources + native) host/IP'ler.
      D1 = |Dd \\ Ds|,  D1_ratio = |Dd \\ Ds| / |Dd| (= 1 - |Dd ∩ Ds|/|Dd|; Ds çok büyük olduğundan simetrik
      Jaccard yerine Dd'ye göre kapsama kullanılır).
  D2  Dinamik kod yükleme (DyDroid). Yazılabilir dizinden açılan .dex/.jar/.apk/.so/... dosyaları;
      D2 = içeriği (SHA-256) APK içindeki hiçbir dosyayla eşleşmeyenlerin sayısı.
  D3  Dosyasız çalıştırılabilir bellek (proc(5), Volatility malfind mantığı). Dosyaya bağlı olmayan x
      izinli bölgeler; kontrol koşusunun süreç başına tabanı düşülür (Frida/ARM çevirisi izleri).
      D3 = max_t max(0, n_t - taban·n_proc_t);  D3_rwx; D3_growth = n_t170 - n_t060.
  D4  Bellekte açığa çıkan stringler (HARVESTER fikri). Bellek parçalarındaki URL host/IP'leri
      (eTLD+1) − statik havuz − whitelist. D4 = |M \\ Ds|.
  D5  Kodda kaydedilen receiver'lar (Android Broadcasts belgesi). Uygulama sürecine ait
      registerReceiver eylemleri − manifest intent-filter eylemleri − kontrol tabanı. D5 = sayı.
Kullanım: python discrepancy.py [--include-partial]
"""
from __future__ import annotations

import argparse
import json
from collections import Counter

import pandas as pd

from common import OUT, RUNS, labels, ok_runs, run_index, run_meta
from dynamic_features import (LABELS, code_loads, dynamic_receivers, maps_stats, memory_hosts,
                              network_features, pcap_summary, resource_cost)
from static_extract import STATIC_OUT
from whitelist import SYSTEM_DOMAINS, TEXT_NAMESPACE_DOMAINS, control_baseline, control_shas

APKID_CATS = ("packer", "obfuscator", "protector", "anti_vm", "anti_debug", "anti_disassembly",
              "manipulator", "dropper", "abnormal")


def load_static() -> dict[str, dict]:
    st = {}
    if STATIC_OUT.exists():
        for line in STATIC_OUT.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "error" not in r:
                st[r["sha256"]] = r
    return st


def scores(sha: str, st: dict, base: dict) -> dict:
    d = RUNS / sha
    meta = run_meta(sha)
    pkg = meta.get("package") or st.get("package", "")
    Ds = set(st.get("static_hosts", []))
    wl_net = SYSTEM_DOMAINS | base["domains"]

    # D1 + ağ
    ps = pcap_summary(d / "net.pcap")
    net = network_features(ps, wl_net)
    direct_ips = {ip for ip in set(ps["out_bytes"]) | set(ps["syn"])
                  if ip not in ps["ip2dom"]}
    Dd = (ps["domains"] - wl_net) | direct_ips
    hidden = Dd - Ds
    D1 = len(hidden)
    D1_ratio = D1 / len(Dd) if Dd else 0.0

    # D2
    loads = code_loads(d)
    eh = set(st.get("entry_hashes", []))
    D2 = sum(1 for l in loads if l["sha256"] and l["sha256"] not in eh)
    D2_unhashed = sum(1 for l in loads if not l["sha256"])

    # D3
    per = {lab: maps_stats(d, lab) for lab in LABELS}
    b = base["d3_per_proc"]
    D3 = max((max(0.0, p["anon_x_regions"] - b * p["n_proc"]) for p in per.values()), default=0.0)
    D3_rwx = max((p["anon_rwx_regions"] for p in per.values()), default=0)
    D3_kb = max((p["anon_x_kb"] for p in per.values()), default=0)
    D3_growth = per["t170"]["anon_x_regions"] - per["t060"]["anon_x_regions"]

    # D4
    mem_by_t = {lab: memory_hosts(d, lab) for lab in LABELS}
    M = set().union(*mem_by_t.values()) - TEXT_NAMESPACE_DOMAINS - SYSTEM_DOMAINS - base["mem_hosts"]
    D4 = len(M - Ds)
    D4_ratio = D4 / len(M) if M else 0.0
    late = (mem_by_t["t170"] - mem_by_t["t060"]) - Ds - TEXT_NAMESPACE_DOMAINS - SYSTEM_DOMAINS - base["mem_hosts"]

    # D5
    dyn = dynamic_receivers(d / "broadcasts.txt", pkg) - base["receivers"]
    man = set(st.get("manifest_receiver_actions", []))
    only_dyn = dyn - man
    D5 = len(only_dyn)
    D5_custom = sum(1 for a in only_dyn if not a.startswith("android."))

    snaps = meta.get("snapshots", [])
    row = {
        "D1": D1, "D1_ratio": round(D1_ratio, 4), "D1_dyn_domains": len(Dd),
        "D2": D2, "D2_code_loads": len(loads), "D2_unhashed": D2_unhashed,
        "D3": D3, "D3_rwx": D3_rwx, "D3_kb": D3_kb, "D3_growth": D3_growth,
        "D4": D4, "D4_ratio": round(D4_ratio, 4), "D4_late": len(late), "D4_mem_hosts": len(M),
        "D5": D5, "D5_custom": D5_custom, "D5_dyn_actions": len(dyn),
        "dyn_n_procs_t170": per["t170"]["n_proc"],
        "dyn_mem_hits": sum(s.get("hits", 0) for s in snaps),
        "dyn_reattached": int(bool(meta.get("reattached"))),
        "status": meta.get("status"),
    }
    row.update(net)
    row.update(resource_cost(meta))
    # açıklama ve rapor için örnekler (modele girmez)
    row["_hidden_domains"] = ";".join(sorted(hidden))[:500]
    row["_mem_only"] = ";".join(sorted(M - Ds))[:500]
    row["_dyn_receivers"] = ";".join(sorted(only_dyn))[:500]
    row["_code_loads"] = ";".join(l["path"] for l in loads)[:500]
    return row


def static_row(st: dict, perm_cols: list[str]) -> dict:
    skip = {"sha256", "source", "abis", "static_hosts", "entry_hashes", "permissions",
            "manifest_receiver_actions", "apkid", "package", "static_s", "apkid_error", "manifest_error"}
    r = {f"s_{k}": v for k, v in st.items() if k not in skip and isinstance(v, (int, float)) and v is not None}
    perms = set(st.get("permissions", []))
    for p in perm_cols:
        r["perm_" + p.split(".")[-1]] = int(p in perms)
    ak = st.get("apkid", {}) or {}
    for c in APKID_CATS:
        r[f"apkid_{c}"] = int(c in ak)
    comp = " ".join(ak.get("compiler", [])).lower()
    r["apkid_compiler_dexlib"] = int("dexlib" in comp)   # yeniden paketleme (smali/apktool) işareti
    r["apkid_compiler_dx_d8_r8"] = int(any(x in comp for x in ("dx", "d8", "r8")))
    r["obfuscated"] = int(any(c in ak for c in ("packer", "obfuscator", "protector")))
    return r


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--include-partial", action="store_true")
    ap.add_argument("--allow-unlabeled", action="store_true", help="test: VT etiketi olmayanları da al")
    args = ap.parse_args()

    lab = labels()
    st_all = load_static()
    base = control_baseline()
    controls = set(control_shas())
    runs = [s for s in ok_runs(args.include_partial) if s not in controls]
    print(f"[i] {len(runs)} koşu; statik kayıt {len(st_all)}; kontrol tabanı: "
          f"{len(base['domains'])} alan, {len(base['mem_hosts'])} bellek host, "
          f"{len(base['receivers'])} receiver, D3 taban/süreç={base['d3_per_proc']}")

    keep = [s for s in runs if s in st_all and (s in lab or args.allow_unlabeled)]
    miss_static = [s for s in runs if s not in st_all]
    if miss_static:
        print(f"[!] statik kaydı olmayan {len(miss_static)} koşu atlandı (önce static_extract.py)")
    freq = Counter(p for s in keep for p in st_all[s].get("permissions", []) if p.startswith("android.permission."))
    perm_cols = sorted(p for p, c in freq.items() if c >= max(2, 0.02 * len(keep)))

    rows = []
    for i, sha in enumerate(keep, 1):
        st = st_all[sha]
        r = {"sha256": sha}
        L = lab.get(sha, {"label": -1, "family": "?", "group": "?:" + sha[:12], "year": ""})
        r.update({"label": L["label"], "family": L["family"], "group": L["group"], "year": L["year"],
                  "package": st.get("package", "")})
        try:
            r.update(scores(sha, st, base))
        except Exception as e:
            print(f"[!] {sha[:12]} dinamik özellik hatası: {type(e).__name__}: {e}")
            continue
        r.update(static_row(st, perm_cols))
        rows.append(r)
        if i % 25 == 0:
            print(f"  {i}/{len(keep)}", flush=True)
    df = pd.DataFrame(rows)
    num = df.select_dtypes("number").columns
    df[num] = df[num].fillna(0)
    df = df.fillna("")
    df.to_csv(OUT / "features.csv", index=False)
    groups = {
        "D1": [c for c in df if c.startswith("D1")], "D2": [c for c in df if c.startswith("D2")],
        "D3": [c for c in df if c.startswith("D3")], "D4": [c for c in df if c.startswith("D4")],
        "D5": [c for c in df if c.startswith("D5")],
        "net": [c for c in df if c.startswith("net_")],
        "dyn_other": ["dyn_n_procs_t170", "dyn_mem_hits", "dyn_reattached"],
        "static": [c for c in df if c.startswith(("s_", "perm_", "apkid_")) or c == "obfuscated"],
    }
    (OUT / "feature_groups.json").write_text(json.dumps(groups, indent=1), encoding="utf-8")
    print(f"[✓] features.csv: {len(df)} satır, {sum(map(len, groups.values()))} özellik; "
          f"sınıflar: {df['label'].value_counts().to_dict()}")


if __name__ == "__main__":
    main()
