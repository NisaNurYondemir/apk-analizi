# -*- coding: utf-8 -*-
"""
dyn_features.py  (BMT-440, Görev I3 + I4)

Çıktılar (results\\ altında):
  features_D.csv           sha, D1..D5 (+ alt sayılar), etiket, grup
  features_net.csv         ağ özellikleri (bağlantı kuruldu mu, veri gönderildi mi ...)
  features_D_controls.csv  kontrol (zararsız test) APK'larının D skorları -> ~0 beklenir
  d3_baseline.csv          kontrol koşularından çıkarılan D3 taban imzaları
  d1_domain_prevalence.csv D1'de kalan alanların kaç koşuda görüldüğü (whitelist gözden geçirme tablosu)
  memory_baseline.json     kontrol koşularının belleğinde görülen çerçeve host/URL'leri (D1/D4'ten düşülür)

Uyuşmazlık skorları (hepsi "çalışma anında görülen AMA statikte görünmeyen" mantığı):

  D1  Statikte görünmeyen ağ alanları.
      dinamik = eTLD+1( DNS sorguları ∪ TLS SNI ∪ HTTP Host ∪ bellek URL host'ları ) − whitelist
      D1 = |dinamik \\ statik|,  D1_ratio = |dinamik \\ statik| / |dinamik|  (|dinamik|=0 ise 0)
      eTLD+1: Mozilla Public Suffix List. Küme farkı/oranı Jaccard ailesinden
      (Jaccard 1901) yönlü bir kapsanmama oranıdır.

  D2  Dinamik kod yükleme (DyDroid, Qu et al., DSN 2017):
      yazılabilir dizinden (/data/data, /data/user, /sdcard, /storage, cache, /data/local/tmp)
      başarıyla açılan .dex/.jar/.apk/.so/.odex/.vdex/.zip (ya da dlopen ile yüklenen) dosyalar,
      APK içinde bulunmayanlar. Hash varsa hash ile, yoksa dosya adıyla karşılaştırılır.

  D3  Dosyasız çalıştırılabilir bellek (proc(5) /proc/pid/maps; Volatility malfind mantığı:
      dosyaya bağlı olmayan ve çalıştırılabilir ya da rwx bölgeler).
      Whitelist: ART/JIT kod önbellekleri, frida-agent. Kontrol APK'larında her süreçte
      görülen (izin, boyut) imzaları taban kabul edilip düşülür (elle sayı yok).
      D3 = t170'teki bölge sayısı, D3_growth = t170 − t060.

  D4  Bellekte açığa çıkan stringler (HARVESTER, Rasthofer et al., NDSS 2016):
      bellek snippet'lerindeki URL ve genel IP'lerden statik string havuzunda olmayanlar.
      URL, statikteki bir URL ile aynıysa ya da statikteki bir URL'nin (en az yol içeren)
      önekiyse "statikte görünür" sayılır.

  D5  Kodda kaydedilen receiver'lar (Android Broadcasts dokümantasyonu: context-registered
      vs manifest-declared receivers): broadcasts.txt'te pakete ait dinamik receiver
      action'ları − manifest receiver action'ları − whitelist.

Statik JSON (data\\static\\<sha>.json) yoksa D1, D4, D5 hesaplanamaz -> boş (NaN) bırakılır,
static_ok=0 yazılır; uydurma değer konmaz.

Kullanım:
    python dyn_features.py --root D:\\bmt440_veri --out results
"""
import argparse
import collections
import glob
import json
import os
import re
import statistics
import sys

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from load_runs import load_runs                                         # noqa: E402
from pcap_utils import analyze_pcap, _is_private                        # noqa: E402
from static_extract import NetStrings, etld1, host_of, valid_ipv4       # noqa: E402

SNAPS = ("t060", "t120", "t170")
WRITABLE_PREFIXES = ("/data/data/", "/data/user/", "/data/user_de/", "/sdcard/", "/storage/",
                     "/mnt/sdcard/", "/mnt/media_rw/", "/data/local/tmp/")
CODE_EXTS = (".dex", ".jar", ".apk", ".so", ".odex", ".vdex", ".zip")
DLOPEN_APIS = ("dlopen", "android_dlopen_ext")
# Bir bellek alanı tüm koşuların en az yarısında görülüyorsa (sınıftan bağımsız)
# uygulamaya özgü değil, çerçeve/sistem stringidir. Örnek veride dağılım net biçimde
# ikiye ayrıldı: %75–92 (çerçeve) ile <= %19 (uygulama). Eşik bu boşluğun ortası.
UBIQ_SHARE = 0.50
MEM_CACHE = {}


# ------------------------------------------------------------------ whitelist
class Whitelist:
    def __init__(self, path):
        with open(path, encoding="utf-8") as f:
            w = json.load(f)
        self.domains = {d.lower() for d in w["domains"]["items"]}
        self.ips = set(w["ips"]["items"])
        self.private_ok = w["ips"].get("private_ranges_excluded", True)
        # IPv4'e benzeyen OID'ler (1.3.6.1 ...): sertifika verisinden, IP değil
        self.oid_prefixes = tuple((w["ips"].get("oid_prefixes") or {}).get("items", []))
        self.code_paths = w["code_paths"]["substrings"]
        self.maps_names = w["maps"]["name_substrings"]
        self.actions = set(w["receiver_actions"]["items"])

    def domain(self, d):
        d = (d or "").lower()
        return any(d == w or d.endswith("." + w) for w in self.domains)

    def ip(self, ip):
        if ip in self.ips:
            return True
        if any(ip == p or (p.endswith(".") and ip.startswith(p)) for p in self.oid_prefixes):
            return True
        return self.private_ok and _is_private(ip)

    def code_path(self, p):
        return any(s in p for s in self.code_paths)

    def maps_name(self, name):
        return any(s in name for s in self.maps_names)

    def action(self, a, pkg):
        return a.replace(pkg, "<PKG>") in self.actions if pkg else a in self.actions


# ------------------------------------------------------------------ okuyucular
def read_json(path, default=None):
    if not path or not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def norm_url(u):
    u = u.strip().rstrip(".,;)]}'\"")
    u = re.split(r"[?#\s]", u, maxsplit=1)[0]
    m = re.match(r"(?i)^([a-z]+)://([^/]+)(/.*)?$", u)
    if not m:
        return ""
    return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3) or '/'}"


def memory_net(row):
    """Bellek snippet'lerinden URL/host/IP kümeleri; anlık görüntü bazında da."""
    per = {}
    allns = NetStrings()
    for lab in SNAPS:
        js = read_json(row.get(f"strings_{lab}"), None)
        if not isinstance(js, dict):
            per[lab] = None            # dosya yok/okunamadı -> EKSİK veri (0 değil)
            continue
        ns = NetStrings()
        for s in js.get("snippets", []) or []:
            if isinstance(s, str):
                # Snippet sabit bir pencereyle kesilir: son boşluktan sonraki parça
                # yarım olabilir ("android.com" -> "android.co"), bu yüzden atılır.
                s = s.rsplit(" ", 1)[0] if " " in s.rstrip() else s
                ns.feed(s)
                allns.feed(s)
        per[lab] = ns
    return allns, per


def parse_maps(path):
    """/proc/pid/maps satırları -> (izin, boyut_kb, ad)."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                p = line.split(None, 5)
                if len(p) < 5 or "-" not in p[0]:
                    continue
                try:
                    a, b = (int(x, 16) for x in p[0].split("-"))
                except ValueError:
                    continue
                name = p[5].strip() if len(p) > 5 else ""
                out.append((p[1], (b - a) // 1024, name))
    except OSError:
        pass
    return out


def d3_candidates(regions, wl):
    """Dosyasız exec bölgeleri: anonim/memfd/(deleted) + x, ya da her türlü rwx."""
    c = []
    for perm, kb, name in regions:
        if "x" not in perm:
            continue
        if wl.maps_name(name):
            continue
        fileless = (name == "" or name.startswith("[anon") or name.startswith("/memfd:")
                    or "(deleted)" in name)
        rwx = perm.startswith("rwx")
        if fileless or rwx:
            kind = "anon" if (name == "" or name.startswith("[anon")) else \
                   "memfd" if name.startswith("/memfd:") else "deleted" if "(deleted)" in name else "file_rwx"
            c.append((perm, kb, kind))
    return c


def build_d3_baseline(ctrl_rows, wl):
    """Kontrol koşularındaki her süreç dosyası için imza sayıları; medyan = taban."""
    per_sig = collections.defaultdict(list)
    n = 0
    for _, r in ctrl_rows.iterrows():
        for f in (r.get("maps_t170") or "").split(";"):
            if not f:
                continue
            n += 1
            cnt = collections.Counter(d3_candidates(parse_maps(f), wl))
            for sig, k in cnt.items():
                per_sig[sig].append(k)
    base = collections.Counter()
    for sig, ks in per_sig.items():
        ks = ks + [0] * (n - len(ks))          # o imzayı hiç görmeyen dosyalar = 0
        m = int(statistics.median(ks)) if ks else 0
        if m > 0:
            base[sig] = m
    return base, n


def build_mem_baseline(ctrl_rows):
    """
    Kontrol APK'larının belleğinde görülen host/URL'ler: Android çerçevesinin ve
    sistem kütüphanelerinin her süreçte bulunan stringleri (ör. XML ad alanları,
    font lisans adresleri). Uygulamaya özgü olmadıkları için D1/D4'ten düşülür.
    """
    hosts, urls = set(), set()
    for _, r in ctrl_rows.iterrows():
        allns, _ = memory_net(r)
        hosts |= allns.hosts
        urls |= {norm_url(u) for u in allns.urls} - {""}
    doms = {etld1(h) for h in hosts} - {""}
    return {"hosts": hosts, "domains": doms, "urls": urls}


def truncated_of(h, known):
    """Bellek taraması snippet'i kestiğinde 'android.com' -> 'android.co' gibi
    kısalmış host'lar oluşur; bilinen bir host'un katı öneki olan host atılır."""
    return any(k != h and k.startswith(h) for k in known)


def parse_broadcasts(path, pkg):
    """Pakete (ya da pkg:alt_süreç) ait dinamik receiver'lar ve action'ları."""
    if not path or not os.path.exists(path) or not pkg:
        return None, set()
    with open(path, encoding="utf-8", errors="ignore") as f:
        txt = f.read()
    txt = txt.split("Receiver Resolver Table", 1)[0]
    n_lists, actions = 0, set()
    pat = re.compile(r"^\{\S+ \d+ " + re.escape(pkg) + r"(:[^/ ]+)?/")
    for blk in re.split(r"\n\s*\* ReceiverList", txt)[1:]:
        if pat.match(blk):
            n_lists += 1
            actions.update(re.findall(r'Action: "([^"]+)"', blk))
    return n_lists, actions


# ------------------------------------------------------------------ hesaplar
def compute_row(r, wl, d3_base, mem_base):
    sha = r["sha256"]
    st = read_json(r.get("static_json"), None)
    static_ok = st is not None
    pkg = r.get("package") or (st or {}).get("package") or ""
    out = {"sha256": sha, "label": r["label"], "group": r["group"], "family": r.get("family", ""),
           "package": pkg, "static_ok": int(static_ok)}

    # ---- statik kümeler
    if static_ok:
        ns = st.get("network_static", {})
        s_domains = set(ns.get("domains", []))
        s_hosts = set(ns.get("hosts", [])) | set(ns.get("bare_hosts", []))
        s_domains |= {etld1(h) for h in s_hosts} - {""}
        s_ips = set(ns.get("ips", []))
        s_urls = {norm_url(u) for u in ns.get("urls", [])} - {""}
        # yalnızca yol içeren statik URL'ler önek olarak kullanılır
        s_url_prefixes = {u for u in s_urls if len(u.split("/", 3)) == 4 and u.split("/", 3)[3]}
        s_code = st.get("files", {}).get("code_files", [])
        s_code_hash = {c["sha256"] for c in s_code}
        s_code_name = {os.path.basename(c["path"]).lower() for c in s_code}
        s_actions = set(st.get("receiver_actions", []))
    else:
        s_domains = s_ips = s_urls = s_url_prefixes = s_code_hash = s_code_name = s_actions = set()

    # ---- pcap
    pc = analyze_pcap(r["net_pcap"]) if r.get("net_pcap") else None
    out["pcap_ok"] = int(bool(pc) and not pc.get("error"))

    # ---- bellek
    mem, mem_per = MEM_CACHE.get(sha) or memory_net(r)
    n_str = sum(1 for v in mem_per.values() if v is not None)
    out["n_strings_snapshots"] = n_str
    mem_ok = n_str > 0     # ör. Frida belleği okuyamadıysa: bellek tabanlı skorlar NaN
    out["mem_ok"] = int(mem_ok)
    known = mem_base["hosts"] | wl.domains | mem_base.get("all_hosts", set())
    ubiq = mem_base.get("ubiquitous", set())
    mem_hosts = {h for h in mem.hosts
                 if etld1(h) not in mem_base["domains"] and etld1(h) not in ubiq
                 and not truncated_of(h, known)}
    mem_ips = {i for i in mem.ips if not wl.ip(i)}

    # ================= D1
    net_hosts = set()
    if pc:
        net_hosts = set(pc["dns_queries"]) | pc["sni"] | pc["http_hosts"]
    dom_net = {etld1(h) for h in net_hosts} - {""}
    dom_mem = {etld1(h) for h in mem_hosts} - {""}
    dom_net = {d for d in dom_net if not wl.domain(d)}
    dom_mem = {d for d in dom_mem if not wl.domain(d)}
    dyn = dom_net | dom_mem
    out["n_dyn_domains"] = len(dyn)
    out["n_dyn_domains_net"] = len(dom_net)
    out["n_dyn_domains_mem"] = len(dom_mem) if mem_ok else None
    if static_ok:
        hid = dyn - s_domains
        out["D1"] = len(hid)
        out["D1_ratio"] = len(hid) / len(dyn) if dyn else 0.0
        out["D1_net"] = len(dom_net - s_domains)
        out["D1_mem"] = len(dom_mem - s_domains) if mem_ok else None
        # DNS'siz doğrudan IP bağlantıları (el sıkışma tamam, statikte yok)
        resolved = set()
        if pc:
            for ips in pc["dns_answers"].values():
                resolved |= ips
        direct = set()
        if pc:
            for (lip, lp, rip, rp, proto), fl in pc["flows"].items():
                if proto == "tcp" and fl["synack"] and rip not in resolved and not wl.ip(rip):
                    direct.add(rip)
        out["D1_ip_nodns"] = len(direct - s_ips)
        out["D1_hidden_list"] = ";".join(sorted(hid))[:2000]
    else:
        for k in ("D1", "D1_ratio", "D1_net", "D1_mem", "D1_ip_nodns"):
            out[k] = None
        out["D1_hidden_list"] = ""

    # ================= D2
    events = read_json(r.get("file_events"), []) or []
    loaded = {}
    for e in events:
        if not isinstance(e, dict) or not e.get("ok"):
            continue
        p = e.get("path") or ""
        low = p.lower()
        writable = low.startswith(WRITABLE_PREFIXES) or "/cache/" in low
        code = low.endswith(CODE_EXTS) or e.get("api") in DLOPEN_APIS
        if writable and code and not wl.code_path(p):
            loaded[p] = e
    meta = read_json(r.get("meta_json"), {}) or {}
    d2_hashes = meta.get("d2_hashes") or meta.get("d2") or \
        read_json(os.path.join(r["run_dir"], "d2_hashes.json"), None)
    hash_map = {}
    if isinstance(d2_hashes, dict):
        hash_map = {k: v for k, v in d2_hashes.items() if isinstance(v, str)}
    elif isinstance(d2_hashes, list):
        for x in d2_hashes:
            if isinstance(x, dict) and x.get("path") and x.get("sha256"):
                hash_map[x["path"]] = x["sha256"]
    out["D2_writable_code"] = len(loaded)
    out["D2_dex_jar_apk"] = sum(1 for p in loaded if p.lower().endswith((".dex", ".jar", ".apk", ".odex", ".vdex", ".zip")))
    out["D2_so"] = sum(1 for p in loaded if p.lower().endswith(".so"))
    out["D2_hash_based"] = int(bool(hash_map))
    if static_ok:
        not_in = 0
        for p in loaded:
            h = hash_map.get(p)
            if h:
                not_in += h not in s_code_hash
            else:
                not_in += os.path.basename(p).lower() not in s_code_name
        out["D2"] = not_in
    else:
        out["D2"] = len(loaded)        # statik yoksa APK karşılaştırması yapılamaz: üst sınır
    out["D2_list"] = ";".join(sorted(loaded))[:2000]

    # ================= D3
    for lab in SNAPS:
        cnt = kb = 0
        for f in (r.get(f"maps_{lab}") or "").split(";"):
            if not f:
                continue
            c = collections.Counter(d3_candidates(parse_maps(f), wl))
            c.subtract(d3_base)
            for sig, k in c.items():
                if k > 0:
                    cnt += k
                    kb += k * sig[1]
        out[f"D3_{lab}"] = cnt
        out[f"D3_kb_{lab}"] = kb
    out["D3"] = out["D3_t170"]
    out["D3_growth"] = out["D3_t170"] - out["D3_t060"]

    # ================= D4
    m_urls = set()
    for u in mem.urls:
        nu = norm_url(u)
        if not nu:
            continue
        h = host_of(nu)
        if valid_ipv4(h):
            if wl.ip(h):
                continue
        elif wl.domain(etld1(h)) or not etld1(h) or etld1(h) in mem_base["domains"] \
                or etld1(h) in ubiq \
                or truncated_of(h, known):
            continue
        if any(b.startswith(nu) or nu.startswith(b) for b in mem_base["urls"]):
            continue
        m_urls.add(nu)
    out["n_mem_urls"] = len(m_urls) if mem_ok else None
    out["n_mem_ips"] = len(mem_ips) if mem_ok else None
    if static_ok and mem_ok:
        hid_u = {u for u in m_urls if u not in s_urls and not any(u.startswith(p) for p in s_url_prefixes)}
        hid_i = mem_ips - s_ips
        tot = len(m_urls) + len(mem_ips)
        out["D4_urls"] = len(hid_u)
        out["D4_ips"] = len(hid_i)
        out["D4"] = len(hid_u) + len(hid_i)
        out["D4_ratio"] = out["D4"] / tot if tot else 0.0
        out["D4_list"] = ";".join(sorted(hid_u | hid_i))[:2000]
    else:
        for k in ("D4_urls", "D4_ips", "D4", "D4_ratio"):
            out[k] = None
        out["D4_list"] = ""
    for lab in SNAPS:
        out[f"mem_urls_{lab}"] = len(mem_per[lab].urls) if mem_per[lab] is not None else None

    # ================= D5
    n_lists, dyn_actions = parse_broadcasts(r.get("broadcasts"), pkg)
    dyn_actions = {a for a in dyn_actions if not wl.action(a, pkg)}
    out["D5_n_receiver_lists"] = n_lists
    out["D5_n_dyn_actions"] = len(dyn_actions)
    if static_ok and n_lists is not None:
        hid = dyn_actions - s_actions
        out["D5"] = len(hid)
        out["D5_list"] = ";".join(sorted(hid))[:2000]
    else:
        out["D5"] = None
        out["D5_list"] = ""

    # ================= I4: ağ özellikleri
    net = {"sha256": sha, "label": r["label"], "group": r["group"], "pcap_ok": out["pcap_ok"]}
    if pc and not pc.get("error"):
        flows = pc["flows"]
        ip2dom = {}
        for name, ips in pc["dns_answers"].items():
            for ip in ips:
                ip2dom[ip] = name
        def flow_wl(k, v):
            # akışın alan adı: SNI > HTTP Host > DNS cevabı; whitelist'teyse altyapı trafiği
            if wl.ip(k[2]):
                return True
            name = v.get("sni") or v.get("http_host") or ip2dom.get(k[2])
            return bool(name) and wl.domain(etld1(name) or name)
        tcp = {k: v for k, v in flows.items() if k[4] == "tcp"}
        tcp_nw = {k: v for k, v in tcp.items() if not flow_wl(k, v)}
        est = {k: v for k, v in tcp.items() if v["synack"]}
        est_nw = {k: v for k, v in tcp_nw.items() if v["synack"]}
        net.update({
            "n_packets": pc["n_packets"],
            "dns_queries": len(pc["dns_queries"]),
            "dns_unique_names": len(set(pc["dns_queries"])),
            "tcp_syn_attempts": sum(1 for v in tcp.values() if v["syn"]),
            "tcp_established": len(est),
            "tcp_established_nonwl": len(est_nw),
            # "Bağlantı kuruldu mu": en az bir TCP el sıkışması tamamlandı (SYN/ACK alındı)
            "connection_established": int(len(est) > 0),
            "connection_established_nonwl": int(len(est_nw) > 0),
            # "Veri gerçekten gönderildi mi": kurulan bağlantıda cihazdan dışarı payload
            "out_payload_bytes": sum(v["out_payload"] for v in est.values()),
            "out_payload_bytes_nonwl": sum(v["out_payload"] for v in est_nw.values()),
            "in_payload_bytes": sum(v["in_payload"] for v in est.values()),
            "data_sent": int(any(v["out_payload"] > 0 for v in est.values())),
            "data_sent_nonwl": int(any(v["out_payload"] > 0 for v in est_nw.values())),
            "unique_remote_ips": len({k[2] for k in flows if not _is_private(k[2])}),
            "unique_remote_domains": len({etld1(h) for h in net_hosts} - {""}),
            "unique_remote_domains_nonwl": len(dom_net),
            "tls_flows": sum(1 for v in est.values() if v["tls"]),
            "tls_ratio": (sum(1 for v in est.values() if v["tls"]) / len(est)) if est else 0.0,
            "http_hosts": len(pc["http_hosts"]),
        })
    return out, net


def compute_features(root, out, whitelist_path=None):
    """features_D.csv, features_net.csv ve yardımcı tabloları yazar; (fD, fN) döndürür."""
    class _A:
        pass
    a = _A()
    a.root, a.out = root, out
    os.makedirs(a.out, exist_ok=True)
    wl = Whitelist(whitelist_path or os.path.join(HERE, "whitelist.json"))

    df, _ = load_runs(a.root, include_controls=True)
    ctrl_file = os.path.join(a.root, "data", "meta", "controls.txt")
    ctrl_shas = set()
    if os.path.exists(ctrl_file):
        ctrl_shas = {l.strip().lower() for l in open(ctrl_file, encoding="utf-8") if l.strip()}
    is_ctrl = (df["label"] == -1) | df["sha256"].isin(ctrl_shas)
    ctrl, data = df[is_ctrl], df[~is_ctrl]

    base, n_files = build_d3_baseline(ctrl, wl)
    pd.DataFrame([{"perm": s[0], "size_kb": s[1], "kind": s[2], "count_per_process": k}
                  for s, k in base.items()]).to_csv(os.path.join(a.out, "d3_baseline.csv"), index=False)
    print(f"D3 tabanı: {len(ctrl)} kontrol koşusu, {n_files} süreç dosyası, {sum(base.values())} bölge/süreç")

    mem_base = build_mem_baseline(ctrl)
    with open(os.path.join(a.out, "memory_baseline.json"), "w", encoding="utf-8") as f:
        json.dump({k: sorted(v) for k, v in mem_base.items()}, f, indent=1, ensure_ascii=False)
    print(f"Bellek tabanı: {len(mem_base['domains'])} alan, {len(mem_base['urls'])} URL (kontrol koşularından)")

    # ---- Tüm koşuların bellek kümeleri (etiket KULLANILMADAN):
    #  (a) her koşuda görülen host'lar -> kesik host tespiti için "bilinen host" kümesi
    #  (b) koşuların >= UBIQ_SHARE'inde bellekte görülen eTLD+1'ler = sınıftan bağımsız
    #      çerçeve/sistem stringleri (ör. TagSoup ccil.org, SAX xml.org, XMP adobe.com).
    #      Uygulamaya özgü olamazlar; D1/D4'ten düşülür ve tablo olarak raporlanır.
    print("Bellek stringleri okunuyor (yaygınlık ön geçişi)...")
    MEM_CACHE.clear()
    dom_count = collections.Counter()
    all_hosts = set()
    for _, r in data.iterrows():
        mn = memory_net(r)
        MEM_CACHE[r["sha256"]] = mn
        all_hosts |= mn[0].hosts
        dom_count.update({etld1(h) for h in mn[0].hosts} - {""})
    n_runs = max(1, len(data))
    mem_base["all_hosts"] = all_hosts
    ubiq = {d for d, c in dom_count.items() if c / n_runs >= UBIQ_SHARE}
    # kesik varyantlar ayrı sayılmasın: yaygın bir alanın öneki olan alanlar da yaygın sayılır
    mem_base["ubiquitous"] = ubiq
    pd.DataFrame([{"domain": d, "n_runs": c, "share": c / n_runs, "ubiquitous_excluded": d in ubiq}
                  for d, c in dom_count.most_common()]).to_csv(os.path.join(a.out, "mem_domain_prevalence.csv"), index=False)
    print(f"Yaygın (>= %{int(UBIQ_SHARE*100)}) bellek alanları düşüldü: {sorted(ubiq)}")

    rows, nets = [], []
    for i, (_, r) in enumerate(data.iterrows(), 1):
        d, n = compute_row(r, wl, base, mem_base)
        rows.append(d)
        nets.append(n)
        if i % 25 == 0:
            print(f"  {i}/{len(data)}")
    # Bellekte görülen alanların koşular arası yaygınlığı (etiket KULLANILMAZ).
    # Whitelist kararları için rapora tablo olarak konur; otomatik eşik uygulanmaz.
    prev = collections.Counter()
    for d in rows:
        for x in set(filter(None, (d.get("D1_hidden_list") or "").split(";"))):
            prev[x] += 1
    pd.DataFrame([{"domain": k, "n_runs": v, "share": v / max(1, len(rows))} for k, v in prev.most_common()]) \
        .to_csv(os.path.join(a.out, "d1_domain_prevalence.csv"), index=False)

    fD = pd.DataFrame(rows)
    fN = pd.DataFrame(nets)
    fD.to_csv(os.path.join(a.out, "features_D.csv"), index=False)
    fN.to_csv(os.path.join(a.out, "features_net.csv"), index=False)
    crow = [compute_row(r, wl, base, mem_base)[0] for _, r in ctrl.iterrows()]
    pd.DataFrame(crow).to_csv(os.path.join(a.out, "features_D_controls.csv"), index=False)

    print(f"features_D.csv: {len(fD)} satır (statik JSON'u olan: {int(fD['static_ok'].sum()) if len(fD) else 0})")
    print(f"features_net.csv: {len(fN)} satır (pcap'i olan: {int(fN['pcap_ok'].sum()) if len(fN) else 0})")
    if crow:
        c = pd.DataFrame(crow)
        cols = [k for k in ("D1", "D2", "D3", "D4", "D5") if k in c]
        print("Kontrol APK'ları (~0 beklenir):")
        print(c[["sha256", "package"] + cols].to_string(index=False))
    return fD, fN


def main():
    ap = argparse.ArgumentParser(description="BMT-440 D1–D5 ve ağ özellikleri (I3, I4)")
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default="results")
    ap.add_argument("--whitelist", default=os.path.join(HERE, "whitelist.json"))
    a = ap.parse_args()
    compute_features(a.root, a.out, a.whitelist)
    return 0


if __name__ == "__main__":
    sys.exit(main())
