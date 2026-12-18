# -*- coding: utf-8 -*-
"""
pcap_utils.py  (BMT-440, D1 ve I4 için ortak pcap ayrıştırıcı)

net.pcap emülatör içindeki tcpdump ile alınır (bağlantı türü genelde
LINUX_SLL=113; Ethernet ve RAW da desteklenir). dpkt ile okunur.

Çıkarılanlar:
  * DNS sorgu adları (UDP/53, RFC 1035)
  * TLS ClientHello SNI (RFC 6066 §3)
  * HTTP Host başlığı (RFC 9110 §7.2)
  * TCP akışları: 3'lü el sıkışma tamamlandı mı (SYN -> SYN/ACK -> ACK,
    RFC 9293 §3.5), cihazdan dışarı giden uygulama verisi (payload bayt).

"Yerel" adres: emülatörün kendi adresleri (10.0.2.15 vb., Android Emulator
networking dokümantasyonu). Pcap'te DNS sorgusu gönderen ya da SYN başlatan özel
(RFC 1918) adresler yerel kabul edilir.
"""
import ipaddress
import socket
import struct

import dpkt

EMULATOR_LOCAL = {"10.0.2.15"}


def _ip_str(b):
    try:
        return socket.inet_ntop(socket.AF_INET6 if len(b) == 16 else socket.AF_INET, b)
    except Exception:
        return ""


def _is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
    except ValueError:
        return True


def _l3(buf, linktype):
    """Bağlantı katmanını soyup dpkt IP/IP6 nesnesi döndürür."""
    try:
        if linktype == 113:                      # LINUX_SLL
            pkt = dpkt.sll.SLL(buf).data
        elif linktype == 276:                    # LINUX_SLL2
            pkt = dpkt.sll2.SLL2(buf).data if hasattr(dpkt, "sll2") else None
        elif linktype == 1:                      # Ethernet
            pkt = dpkt.ethernet.Ethernet(buf).data
        elif linktype in (101, 12, 14):          # RAW IP
            pkt = dpkt.ip.IP(buf) if (buf[0] >> 4) == 4 else dpkt.ip6.IP6(buf)
        else:
            return None
    except Exception:
        return None
    return pkt if isinstance(pkt, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def parse_sni(payload):
    """TLS ClientHello'dan server_name uzantısını okur; yoksa None."""
    try:
        if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        p = 5 + 4                                   # record header + handshake header
        p += 2 + 32                                 # version + random
        sid = payload[p]; p += 1 + sid
        cs = struct.unpack("!H", payload[p:p + 2])[0]; p += 2 + cs
        cm = payload[p]; p += 1 + cm
        ext_total = struct.unpack("!H", payload[p:p + 2])[0]; p += 2
        end = min(len(payload), p + ext_total)
        while p + 4 <= end:
            et, el = struct.unpack("!HH", payload[p:p + 4]); p += 4
            if et == 0:                             # server_name
                q = p + 2
                while q + 3 <= p + el:
                    nt = payload[q]; nl = struct.unpack("!H", payload[q + 1:q + 3])[0]; q += 3
                    if nt == 0:
                        return payload[q:q + nl].decode("ascii", "ignore").lower()
                    q += nl
            p += el
    except Exception:
        return None
    return None


def parse_http_host(payload):
    if not payload[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT"):
        return None
    for line in payload.split(b"\r\n")[1:40]:
        if line.lower().startswith(b"host:"):
            return line[5:].strip().split(b":")[0].decode("ascii", "ignore").lower()
    return None


def analyze_pcap(path):
    """
    Dönüş: dict
      dns_queries: [qname...] (tekrarlarla), sni: set, http_hosts: set,
      flows: {(local_ip, lport, remote_ip, rport, proto): {...}},
      dns_answers: {qname: set(ip)}, n_packets, error
    """
    if str(path).endswith(".json"):
        return summary_from_json(path)
    out = {"dns_queries": [], "dns_answers": {}, "sni": set(), "http_hosts": set(),
           "flows": {}, "n_packets": 0, "error": ""}
    try:
        f = open(path, "rb")
    except OSError as e:
        out["error"] = str(e)
        return out
    with f:
        try:
            try:
                rd = dpkt.pcap.Reader(f)
            except ValueError:
                f.seek(0)
                rd = dpkt.pcapng.Reader(f)
            lt = rd.datalink()
            locals_ = set(EMULATOR_LOCAL)
            pkts = []
            for ts, buf in rd:
                ip = _l3(buf, lt)
                if ip is None:
                    continue
                pkts.append((ts, ip))
                l4 = ip.data
                # yerel adresleri öğren: DNS sorgusu atan / SYN başlatan özel adres
                src = _ip_str(ip.src)
                if isinstance(l4, dpkt.udp.UDP) and l4.dport == 53 and _is_private(src):
                    locals_.add(src)
                if isinstance(l4, dpkt.tcp.TCP) and (l4.flags & dpkt.tcp.TH_SYN) and not (l4.flags & dpkt.tcp.TH_ACK) and _is_private(src):
                    locals_.add(src)
        except Exception as e:
            out["error"] = f"pcap okunamadı: {e}"
            pkts = []

    for ts, ip in pkts:
        out["n_packets"] += 1
        src, dst = _ip_str(ip.src), _ip_str(ip.dst)
        l4 = ip.data
        outbound = src in locals_ and dst not in locals_
        inbound = dst in locals_ and src not in locals_
        if not (outbound or inbound):
            continue
        if isinstance(l4, dpkt.udp.UDP):
            proto = "udp"
            lport, rport = (l4.sport, l4.dport) if outbound else (l4.dport, l4.sport)
            if 53 in (l4.sport, l4.dport):
                try:
                    dns = dpkt.dns.DNS(l4.data)
                    if dns.qr == dpkt.dns.DNS_Q:
                        for q in dns.qd:
                            out["dns_queries"].append(q.name.lower().rstrip("."))
                    else:
                        for an in dns.an:
                            if an.type in (dpkt.dns.DNS_A, dpkt.dns.DNS_AAAA):
                                out["dns_answers"].setdefault(an.name.lower().rstrip("."), set()).add(_ip_str(an.rdata))
                except Exception:
                    pass
        elif isinstance(l4, dpkt.tcp.TCP):
            proto = "tcp"
            lport, rport = (l4.sport, l4.dport) if outbound else (l4.dport, l4.sport)
        else:
            continue
        remote = dst if outbound else src
        local = src if outbound else dst
        key = (local, lport, remote, rport, proto)
        fl = out["flows"].setdefault(key, {"syn": False, "synack": False, "ack": False,
                                           "out_payload": 0, "in_payload": 0, "out_pkts": 0, "in_pkts": 0,
                                           "tls": False, "sni": None, "http_host": None, "first_ts": ts})
        data = bytes(l4.data) if l4.data else b""
        if outbound:
            fl["out_pkts"] += 1
            fl["out_payload"] += len(data)
        else:
            fl["in_pkts"] += 1
            fl["in_payload"] += len(data)
        if proto == "tcp":
            fg = l4.flags
            if outbound and (fg & dpkt.tcp.TH_SYN) and not (fg & dpkt.tcp.TH_ACK):
                fl["syn"] = True
            elif inbound and (fg & dpkt.tcp.TH_SYN) and (fg & dpkt.tcp.TH_ACK):
                fl["synack"] = True
            elif outbound and (fg & dpkt.tcp.TH_ACK) and fl["synack"]:
                fl["ack"] = True
            if outbound and data:
                sni = parse_sni(data)
                if sni:
                    fl["tls"] = True
                    fl["sni"] = sni
                    out["sni"].add(sni)
                elif data[:1] == b"\x16" and data[1:2] == b"\x03":
                    fl["tls"] = True
                h = parse_http_host(data)
                if h:
                    fl["http_host"] = h
                    out["http_hosts"].add(h)
    out["locals"] = sorted(locals_)
    return out


# ---- pcap özeti (v2): pcap'in kendisi (yük baytları) makineden çıkmasın diye analyze_pcap çıktısı JSON olarak
# taşınır. İçinde yalnız alan adları, SNI/Host, akış anahtarları ve sayaçlar var; yük yok. analyze_pcap(.json)
# bu dosyayı okur ve pcap'ten okunmuş haliyle birebir aynı yapıyı döndürür.
def summary_to_json(out):
    return {"dns_queries": list(out["dns_queries"]),
            "dns_answers": {k: sorted(v) for k, v in out["dns_answers"].items()},
            "sni": sorted(out["sni"]), "http_hosts": sorted(out["http_hosts"]),
            "flows": [[list(k), v] for k, v in out["flows"].items()],
            "n_packets": out["n_packets"], "error": out["error"], "locals": out.get("locals", [])}


def summary_from_json(path):
    import json
    with open(path, encoding="utf-8") as f:
        j = json.load(f)
    return {"dns_queries": j["dns_queries"],
            "dns_answers": {k: set(v) for k, v in j["dns_answers"].items()},
            "sni": set(j["sni"]), "http_hosts": set(j["http_hosts"]),
            "flows": {tuple(k): v for k, v in j["flows"]},
            "n_packets": j["n_packets"], "error": j["error"], "locals": j.get("locals", [])}
