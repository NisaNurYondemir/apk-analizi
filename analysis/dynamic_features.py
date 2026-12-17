"""runs/<sha>/ çıktılarından dinamik gözlemler (ağ, bellek, dosya, receiver).

Burada yalnızca HAM gözlem kümeleri/sayıları üretilir; D1–D5 uyuşmazlık skorları
statik kümelerle birlikte discrepancy.py'de hesaplanır.
"""
from __future__ import annotations

import ipaddress
import json
import re
import struct
from collections import defaultdict
from pathlib import Path

import dpkt

from common import etld1, hosts_from_bytes, is_public_ip

LABELS = ("t060", "t120", "t170")


# ------------------------------------------------------------------ ağ (net.pcap; tcpdump -i any -> LINUX_SLL)

def _sni(payload: bytes) -> str | None:
    """TLS ClientHello'dan server_name (RFC 6066) — yalnızca ilk kayıt."""
    try:
        if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        p = 9 + 2 + 32  # kayıt başlığı(5) + el sıkışma başlığı(4) + sürüm(2) + random(32)
        sid = payload[p]; p += 1 + sid
        cs = struct.unpack("!H", payload[p:p + 2])[0]; p += 2 + cs
        cm = payload[p]; p += 1 + cm
        ext_end = p + 2 + struct.unpack("!H", payload[p:p + 2])[0]; p += 2
        while p + 4 <= ext_end and p + 4 <= len(payload):
            et, el = struct.unpack("!HH", payload[p:p + 4]); p += 4
            if et == 0:  # server_name
                n = struct.unpack("!H", payload[p + 3:p + 5])[0]
                return payload[p + 5:p + 5 + n].decode("ascii", "replace")
            p += el
    except (IndexError, struct.error):
        return None
    return None


_HTTP_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) [^\r\n]+\r\n(?:[^\r\n]*\r\n)*?Host: *([^\r\n:]+)",
                      re.I)


def pcap_summary(path: Path) -> dict:
    """DNS sorgu/cevap, TLS SNI, HTTP Host; uzak IP başına bayt ve bağlantı (SYN / SYN-ACK).
    'Veri gerçekten gönderildi mi' = TCP yükü taşıyan giden paketler (bağlantı kurma/ACK hariç)."""
    res = {"domains": set(), "dns_q": set(), "sni": set(), "http_hosts": set(),
           "ip2dom": {}, "out_bytes": defaultdict(int), "in_bytes": defaultdict(int),
           "syn": defaultdict(int), "synack": defaultdict(int), "udp_out": defaultdict(int),
           "n_packets": 0, "ok": False}
    if not path.exists() or path.stat().st_size < 24:
        return res
    try:
        with open(path, "rb") as f:
            try:
                reader = dpkt.pcap.Reader(f)
            except ValueError:
                return res
            link = reader.datalink()
            for _ts, buf in reader:
                res["n_packets"] += 1
                try:
                    if link == 113:
                        ip = dpkt.sll.SLL(buf).data
                    elif link == 1:
                        ip = dpkt.ethernet.Ethernet(buf).data
                    elif link == 276:
                        ip = dpkt.sll2.SLL2(buf).data
                    else:
                        ip = dpkt.ip.IP(buf)
                except (dpkt.UnpackError, AttributeError):
                    continue
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue
                src = _ipstr(ip.src); dst = _ipstr(ip.dst)
                l4 = ip.data
                out = is_public_ip(dst) and not is_public_ip(src)
                inc = is_public_ip(src) and not is_public_ip(dst)
                if isinstance(l4, dpkt.udp.UDP):
                    if 53 in (l4.sport, l4.dport):
                        _dns(bytes(l4.data), res)
                    elif out:
                        res["udp_out"][dst] += len(l4.data)
                elif isinstance(l4, dpkt.tcp.TCP):
                    data = bytes(l4.data)
                    flags = l4.flags
                    if out and flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK:
                        res["syn"][dst] += 1
                    if inc and flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK:
                        res["synack"][src] += 1
                    if data:
                        if out:
                            res["out_bytes"][dst] += len(data)
                            s = _sni(data)
                            if s:
                                res["sni"].add(s.lower())
                                res["ip2dom"].setdefault(dst, s.lower())
                            m = _HTTP_RE.match(data)
                            if m:
                                h = m.group(2).decode("latin-1").strip().lower()
                                res["http_hosts"].add(h)
                                res["ip2dom"].setdefault(dst, h)
                        elif inc:
                            res["in_bytes"][src] += len(data)
        res["ok"] = True
    except (dpkt.NeedData, dpkt.UnpackError, OSError):
        res["ok"] = res["n_packets"] > 0  # kesik pcap: okunabilen kısım kullanılır
    for h in res["dns_q"] | res["sni"] | res["http_hosts"]:
        e = etld1(h)
        if e:
            res["domains"].add(e)
    return res


def _ipstr(b: bytes) -> str:
    return str(ipaddress.ip_address(b))


def _dns(payload: bytes, res: dict) -> None:
    try:
        d = dpkt.dns.DNS(payload)
    except (dpkt.UnpackError, IndexError):
        return
    for q in d.qd:
        if q.name:
            res["dns_q"].add(q.name.lower())
    for a in d.an:
        if a.type == dpkt.dns.DNS_A and getattr(a, "ip", None):
            res["ip2dom"][_ipstr(a.ip)] = a.name.lower()
        elif a.type == dpkt.dns.DNS_AAAA and getattr(a, "ip6", None):
            res["ip2dom"][_ipstr(a.ip6)] = a.name.lower()


def network_features(ps: dict, whitelist_domains: set[str]) -> dict:
    """Whitelist dışı uç noktalar için: bağlantı kuruldu mu, veri gönderildi mi, bayt.
    Uzak IP alan adına DNS cevabı / SNI / HTTP Host ile eşlenir; eşlenemeyen IP whitelist dışı sayılır."""
    def allowed(ip: str) -> bool:
        dom = ps["ip2dom"].get(ip)
        return bool(dom) and etld1(dom) in whitelist_domains

    ips = set(ps["out_bytes"]) | set(ps["syn"]) | set(ps["udp_out"]) | set(ps["in_bytes"])
    ext = {ip for ip in ips if not allowed(ip)}
    est = {ip for ip in ext if ps["synack"].get(ip)}
    out_b = sum(ps["out_bytes"][ip] + ps["udp_out"][ip] for ip in ext)
    in_b = sum(ps["in_bytes"][ip] for ip in ext)
    no_dns = {ip for ip in ext if ip not in ps["ip2dom"]}
    return {
        "net_pcap_ok": int(ps["ok"]),
        "net_conn_attempts": sum(ps["syn"][ip] for ip in ext),
        "net_conn_established": len(est),
        "net_any_established": int(bool(est)),
        "net_data_sent": int(out_b > 0),
        "net_bytes_out": out_b,
        "net_bytes_in": in_b,
        "net_remote_ips": len(ext),
        "net_ips_without_dns": len(no_dns),   # DNS'siz doğrudan IP bağlantısı
        "net_domains": len(ps["domains"] - whitelist_domains),
        "net_http_plain": len({etld1(h) for h in ps["http_hosts"]} - whitelist_domains - {None}),
    }


# ------------------------------------------------------------------ bellek stringleri (strings_t*.json)

def memory_snippets(run_dir: Path, label: str) -> list[str]:
    p = run_dir / f"strings_{label}.json"
    if not p.exists():
        return []
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="replace")).get("snippets", [])
    except json.JSONDecodeError:
        return []


def memory_hosts(run_dir: Path, label: str) -> set[str]:
    """Bellekte '://' çevresinden alınan parçalardaki URL host'ları ve genel IP'ler (eTLD+1)."""
    out: set[str] = set()
    for s in memory_snippets(run_dir, label):
        out |= hosts_from_bytes(s.encode("latin-1", "replace"), bare=False, net_only=True)
    return out


# ------------------------------------------------------------------ bellek haritası (maps_t*_<pid>.txt) — D3

def _parse_maps(path: Path):
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        rng, perms, _off, _dev, inode = parts[:5]
        name = parts[5].strip() if len(parts) > 5 else ""
        try:
            a, b = (int(x, 16) for x in rng.split("-"))
        except ValueError:
            continue
        yield a, b, perms, inode, name


def maps_stats(run_dir: Path, label: str) -> dict:
    """proc(5): inode 0 ve dosya yolu olmayan (ya da [anon:...]) + çalıştırılabilir (x) bölgeler = dosyaya
    bağlı olmayan çalıştırılabilir bellek (Volatility malfind mantığının Linux karşılığı).
    rwx olanlar ayrıca sayılır (yazılabilir+çalıştırılabilir = kod enjeksiyonu/açma işareti)."""
    from whitelist import D3_NAME_WHITELIST
    files = sorted(run_dir.glob(f"maps_{label}_*.txt"))
    n_x = n_rwx = kb = 0
    for f in files:
        for a, b, perms, inode, name in _parse_maps(f):
            if "x" not in perms or inode != "0":
                continue
            if name and not name.startswith("[anon:"):
                if name in D3_NAME_WHITELIST or not name.startswith("["):
                    continue
            if name in D3_NAME_WHITELIST:
                continue
            n_x += 1
            kb += (b - a) // 1024
            if perms.startswith("rw"):
                n_rwx += 1
    return {"n_proc": len(files), "anon_x_regions": n_x, "anon_rwx_regions": n_rwx, "anon_x_kb": kb}


# ------------------------------------------------------------------ dosya olayları (file_events.json) — D2

WRITABLE_PREFIXES = ("/data/data/", "/data/user/", "/data/user_de/", "/sdcard/", "/storage/",
                     "/data/local/tmp/", "/mnt/sdcard/")
CODE_EXT = (".dex", ".jar", ".apk", ".odex", ".vdex", ".oat", ".so", ".zip")


def code_loads(run_dir: Path) -> list[dict]:
    """DyDroid (DSN 2017): uygulamanın yazılabilir dizinlerinden açılan kod dosyaları (dinamik kod yükleme)."""
    from whitelist import D2_PATH_WHITELIST
    p = run_dir / "file_events.json"
    if not p.exists():
        return []
    try:
        ev = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    out, seen = [], set()
    for e in ev:
        path = e.get("path", "")
        if not e.get("ok") or not path.startswith(WRITABLE_PREFIXES):
            continue
        if not path.lower().endswith(CODE_EXT) or any(w in path for w in D2_PATH_WHITELIST):
            continue
        if path in seen:
            continue
        seen.add(path)
        out.append({"path": path, "sha256": e.get("sha256"), "ext": path.rsplit(".", 1)[-1].lower()})
    return out


# ------------------------------------------------------------------ receiver'lar (broadcasts.txt) — D5

_RL_RE = re.compile(r"^\s*\* ReceiverList\{\S+ (\d+) ([^/\s]+)/")
_ACT_RE = re.compile(r'^\s*Action: "([^"]+)"')


def dynamic_receivers(path: Path, package: str) -> set[str]:
    """dumpsys activity broadcasts 'Registered Receivers' bölümünde uygulamanın süreç(ler)ine ait
    (registerReceiver ile kodda kaydedilmiş) receiver'ların eylemleri. Süreç adı 'pkg' ya da 'pkg:alt'."""
    if not path.exists() or not package:
        return set()
    acts: set[str] = set()
    cur = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("  Receiver Resolver Table"):
            break
        m = _RL_RE.match(line)
        if m:
            proc = m.group(2)
            cur = proc == package or proc.startswith(package + ":")
            continue
        if cur:
            a = _ACT_RE.match(line)
            if a:
                acts.add(a.group(1))
    return acts


def resource_cost(meta: dict) -> dict:
    t = meta.get("timings_s", {}) or {}
    return {"cost_host_cpu_percent": meta.get("host_cpu_percent"),
            "cost_host_rss_mb": meta.get("host_rss_mb"),
            "cost_install_s": t.get("install"), "cost_restore_s": t.get("restore"),
            "observed_s": meta.get("observed_s")}
