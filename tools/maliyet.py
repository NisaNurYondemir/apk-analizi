# -*- coding: utf-8 -*-
"""N7 maliyet tablosu: koşu başına zaman/CPU/RAM/disk maliyeti, sınıf bazında.
Tüm sayılar runs/<sha>/meta.json, top_t*.txt, dosya boyutları ve logs/static_*.log'dan hesaplanır;
elle girilen sayı yoktur. Yalnız status=ok, source in {malware, benign} koşular (kontroller hariç).
Çıktı: data/meta/maliyet_tablosu.csv (+ .md)
Kullanım: python tools/maliyet.py [--root D:\\bmt440]
"""
import os, re, json, csv, glob, argparse, statistics as st
from datetime import datetime

def q(v, p):
    v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]

def top_app(path, pids):
    """top çıktısından uygulama süreç(ler)inin %CPU toplamı ve RES (MB) toplamı."""
    if not os.path.exists(path) or not pids: return None, None
    cpu = res = 0.0; hit = False
    for line in open(path, errors="ignore"):
        f = line.split()
        if len(f) > 9 and f[0] in pids:
            try:
                r = f[5]; mult = {"K": 1/1024, "M": 1, "G": 1024}.get(r[-1:].upper(), 1/1024)
                res += float(r.rstrip("KkMmGg")) * mult
                cpu += float(f[8]); hit = True
            except ValueError: pass
    return (cpu, res) if hit else (None, None)

def dsize(d):
    return sum(os.path.getsize(os.path.join(a, x)) for a, _, fs in os.walk(d) for x in fs) / 2**20

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    a = ap.parse_args(); R = os.path.join(a.root, "runs")
    ctrl_f = os.path.join(a.root, "data", "meta", "controls.txt")
    ctrl = {l.strip().lower() for l in open(ctrl_f)} if os.path.exists(ctrl_f) else set()
    M = {}
    def add(cls, k, v):
        if v is not None: M.setdefault((k, cls), []).append(float(v))
    for d in os.listdir(R):
        p = os.path.join(R, d, "meta.json")
        if d.startswith("_") or not os.path.exists(p): continue
        m = json.load(open(p, encoding="utf-8"))
        c = m.get("source")
        if m.get("status") != "ok" or c not in ("malware", "benign") or d.lower() in ctrl: continue
        try: add(c, "kosu_duvar_suresi_s", (datetime.fromisoformat(m["finished"]) - datetime.fromisoformat(m["started"])).total_seconds())
        except Exception: pass
        t = m.get("timings_s", {})
        for k in ("restore", "install", "frida_start"): add(c, f"{k}_s", t.get(k))
        sn = m.get("snapshots", [])
        add(c, "bellek_tarama_toplam_s", sum(s.get("scan_s", 0) or 0 for s in sn))
        add(c, "maps_meminfo_toplam_s", sum(s.get("maps_meminfo_s", 0) or 0 for s in sn))
        b = [s.get("bytes_scanned") for s in sn if s.get("bytes_scanned")]
        if b: add(c, "taranan_bellek_MB_ort", st.mean(b) / 2**20)
        add(c, "host_run_one_cpu_yuzde", m.get("host_cpu_percent"))
        add(c, "host_run_one_rss_MB", m.get("host_rss_mb"))
        for s in sn:
            cpu, res = top_app(os.path.join(R, d, f"top_{s.get('label')}.txt"), set((s.get("pids") or {}).keys()))
            add(c, "uygulama_cpu_yuzde_(top)", cpu); add(c, "uygulama_RES_MB_(top)", res)
        pc = os.path.join(R, d, "net.pcap")
        if os.path.exists(pc): add(c, "pcap_MB", os.path.getsize(pc) / 2**20)
        add(c, "kosu_klasoru_MB", dsize(os.path.join(R, d)))
    logs = sorted(glob.glob(os.path.join(a.root, "logs", "static_*.log")), key=os.path.getmtime)
    if logs:
        for line in open(logs[-1], encoding="utf-8", errors="ignore"):
            mm = re.search(r"\((malware|benign)\) tamam ([\d.]+) sn", line)
            if mm: add(mm.group(1), "statik_cikarim_s", mm.group(2))
    out = os.path.join(a.root, "data", "meta", "maliyet_tablosu.csv")
    keys = sorted({k for k, _ in M})
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["metrik", "sinif", "n", "medyan", "ortalama", "p90", "maks"])
        for k in keys:
            for c in ("malware", "benign"):
                v = M.get((k, c))
                if v: w.writerow([k, c, len(v), round(st.median(v), 2), round(st.mean(v), 2), round(q(v, .9), 2), round(max(v), 2)])
    with open(out[:-4] + ".md", "w", encoding="utf-8") as f:
        f.write(f"# Maliyet tablosu (kaynak: runs/*/meta.json, top_t*.txt, {os.path.basename(logs[-1]) if logs else '-'})\n\n")
        f.write("| Metrik | Malware medyan (p90) | Benign medyan (p90) | n (m/b) |\n|---|---|---|---|\n")
        for k in keys:
            mv, bv = M.get((k, "malware"), []), M.get((k, "benign"), [])
            fm = lambda v: f"{st.median(v):.2f} ({q(v, .9):.2f})" if v else "-"
            f.write(f"| {k} | {fm(mv)} | {fm(bv)} | {len(mv)}/{len(bv)} |\n")
    print(open(out[:-4] + ".md", encoding="utf-8").read())

if __name__ == "__main__": main()
