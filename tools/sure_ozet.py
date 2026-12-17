# -*- coding: utf-8 -*-
"""N6 süre deneyi özeti: aynı 10 APK için 60/180/300 sn koşularının basit ölçümleri.
Kaynak: runs/<sha> (180 sn), runs_sure/d060/<sha>, runs_sure/d300/<sha>. Elle girilen sayı yok.
Ölçümler: status, file_events sayısı, pcap boyutu, pcap'teki farklı DNS/SNI host sayısı (dpkt),
son anlık görüntüdeki bellek tarama hit'i ve truncated. Çıktı: data/meta/sure_deneyi_ozet.csv
"""
import os, json, csv, sys, socket
import dpkt
ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
def hosts(p):
    H = set()
    try:
        f = open(p, "rb"); rd = dpkt.pcap.Reader(f) if open(p, "rb").read(4) in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4") else dpkt.pcapng.Reader(f)
        lt = rd.datalink()
        for _, buf in rd:
            try:
                pkt = dpkt.sll.SLL(buf) if lt == 113 else (dpkt.sll2.SLL2(buf) if lt == 276 else dpkt.ethernet.Ethernet(buf))
                ip = pkt.data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)): continue
                t = ip.data
                if isinstance(t, dpkt.udp.UDP) and t.dport == 53:
                    for q in dpkt.dns.DNS(t.data).qd: H.add(q.name.lower())
                elif isinstance(t, dpkt.tcp.TCP) and t.dport == 443 and t.data[:1] == b"\x16":
                    try:
                        ch = dpkt.ssl.TLSRecord(t.data); hs = dpkt.ssl.TLSHandshake(ch.data)
                        for typ, val in hs.data.extensions:
                            if typ == 0: H.add(val[5:].decode(errors="ignore").lower())
                    except Exception: pass
            except Exception: continue
    except Exception: return None
    return len(H)
sel = list(csv.DictReader(open(os.path.join(ROOT, "data/meta/sure_deneyi_secim.csv"))))
rows = []
for s in sel:
    for dur, base in ((60, "runs_sure/d060"), (180, "runs"), (300, "runs_sure/d300")):
        d = os.path.join(ROOT, base, s["sha256"]); mp = os.path.join(d, "meta.json")
        if not os.path.exists(mp): continue
        m = json.load(open(mp, encoding="utf-8"))
        fe = os.path.join(d, "file_events.json"); nfe = None
        if os.path.exists(fe):
            try: x = json.load(open(fe, encoding="utf-8")); nfe = len(x) if isinstance(x, list) else len(x.get("events", x))
            except Exception: pass
        sn = m.get("snapshots") or [{}]; last = sn[-1]
        pc = os.path.join(d, "net.pcap")
        rows.append({"sha12": s["sha256"][:12], "source": s["source"], "package": s["package"], "duration_s": dur,
                     "status": m.get("status"), "file_events": nfe,
                     "pcap_kb": round(os.path.getsize(pc) / 1024, 1) if os.path.exists(pc) else None,
                     "net_hosts": hosts(pc) if os.path.exists(pc) else None,
                     "mem_hits_last": last.get("hits"), "mem_truncated_last": last.get("truncated"),
                     "ui_driver": m.get("ui_driver")})
out = os.path.join(ROOT, "data/meta/sure_deneyi_ozet.csv")
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
for r in rows: print(r)
