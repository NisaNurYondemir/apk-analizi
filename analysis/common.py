"""Analiz ortak yardımcıları: yollar, APK'yı bellekte okuma, etiketler, alan adı ayrıştırma.

Güvenlik: malware zip'leri DİSKE AÇILMAZ; APK baytları bellekte okunur (dynamic/run_one.py load_apk ile aynı mantık).
"""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path

import pyzipper

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
META = DATA / "meta"
RUNS = ROOT / "runs"
OUT = ROOT / "analysis" / "out"
FIG = OUT / "fig"
for d in (OUT, FIG):
    d.mkdir(parents=True, exist_ok=True)


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_apk(sha: str) -> tuple[bytes, str]:
    """(apk_bytes, kaynak). Malware: AES zip'ten bellekte. Benign: data/benign_apks/<sha>.apk (base APK)."""
    z = DATA / "malware_zips" / f"{sha}.zip"
    if z.exists():
        with pyzipper.AESZipFile(z) as zf:
            zf.setpassword(b"infected")
            data = zf.read(zf.namelist()[0])
        src = "malware"
    else:
        b = DATA / "benign_apks" / f"{sha}.apk"
        if not b.exists():
            raise FileNotFoundError(sha)
        data, src = b.read_bytes(), "benign"
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f"SHA-256 uyuşmuyor: {sha}")
    return data, src


# ------------------------------------------------------------------ koşular ve etiketler

def run_index() -> dict[str, dict]:
    """runs/_index.csv'de her SHA'nın SON satırı (en güncel deneme)."""
    return {r["sha256"]: r for r in read_csv(RUNS / "_index.csv")}


def ok_runs(include_partial: bool = False) -> list[str]:
    """Analize girecek koşular. Hoca: başarısız dinamik analizler veri setinden çıkarılır.
    Partial (uygulama ölçümden önce kendini kapattı) isteğe bağlı eklenir."""
    keep = {"ok", "partial"} if include_partial else {"ok"}
    out = []
    for sha, r in run_index().items():
        if r["status"] in keep and (RUNS / sha / "meta.json").exists():
            out.append(sha)
    return sorted(out)


def labels() -> dict[str, dict]:
    """sha -> {label: 0/1, family, group, year}. VT kuralı: malware >=5 motor, benign 0 motor (Zhu et al. 2020).
    Grup: malware için aile (MalwareBazaar signature), benign için paket adı (ilişkili örnekler bölünmesin)."""
    vt = {r["sha256"]: r for r in read_csv(META / "vt_labels.csv")}
    cand = {r["sha256"]: r for r in read_csv(META / "malware_candidates.csv")}
    ben = {r["sha256"]: r for r in read_csv(META / "benign_downloads.csv") if r.get("status") == "ok"}
    out = {}
    for sha, v in vt.items():
        if v.get("vt_label") not in ("malware", "benign"):
            continue
        if v["vt_label"] == "malware":
            c = cand.get(sha, {})
            fam = (c.get("signature") or "").strip() or "unknown"
            out[sha] = {"label": 1, "family": fam, "group": "mal:" + fam.lower(),
                        "year": v.get("year") or c.get("year", "")}
        else:
            pkg = ben.get(sha, {}).get("package", sha[:12])
            out[sha] = {"label": 0, "family": "benign", "group": "ben:" + pkg,
                        "year": v.get("year", "")}
    return out


def run_meta(sha: str) -> dict:
    return json.loads((RUNS / sha / "meta.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------ alan adları (Mozilla PSL, eTLD+1)

@lru_cache(maxsize=1)
def _tld():
    import tldextract
    # Mozilla Public Suffix List; ilk kullanımda indirilir ve analysis/.psl_cache altında saklanır.
    # Yalnızca ICANN bölümü (özel/private ekler — ör. blogspot.com — ayrı eTLD sayılmaz).
    return tldextract.TLDExtract(cache_dir=str(ROOT / "analysis" / ".psl_cache"),
                                 include_psl_private_domains=False)


def etld1(host: str) -> str | None:
    """host -> eTLD+1 (registered domain). IP ise IP'nin kendisi. Geçersizse None."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return None
    host = host.split(":")[0] if host.count(":") == 1 else host
    if is_ip(host):
        return host
    e = _tld()(host)
    if not e.suffix or not e.domain:
        return None
    return f"{e.domain}.{e.suffix}"


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


URL_RE = re.compile(rb"[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://([A-Za-z0-9.\-_]{3,253}|\[[0-9a-fA-F:]+\])(?::\d{1,5})?")
HOST_RE = re.compile(rb"(?<![A-Za-z0-9_\-.])((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24})(?![A-Za-z0-9_\-])")
IPV4_RE = re.compile(rb"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])")


NET_SCHEMES = (b"http", b"https", b"ws", b"wss", b"ftp", b"tcp", b"udp", b"rtsp", b"mqtt", b"ssl", b"tls")


def hosts_from_bytes(b: bytes, bare: bool = True, net_only: bool = False) -> set[str]:
    """Bayt dizisinden URL host'ları, (isteğe bağlı) çıplak alan adları ve genel IPv4'ler -> eTLD+1/IP kümesi.
    Statik havuz (bare=True): bilerek geniş tutulur; havuz büyüdükçe D1/D4 küçülür (muhafazakâr).
    Bellek (bare=False, net_only=True): yalnızca ağ şemalı URL'ler (content://, file:// vb. hariç);
    parçanın sonuna değen host atılır (kesilmiş olabilir); IP yalnızca URL host'u olarak alınır."""
    out: set[str] = set()
    for m in URL_RE.finditer(b):
        if net_only:
            scheme = m.group(0).split(b"://", 1)[0].lower()
            if scheme not in NET_SCHEMES or m.end(1) >= len(b):
                continue
        host = m.group(1).decode("latin-1").strip("[]")
        if is_ip(host):
            if is_public_ip(host):
                out.add(host)
            continue
        e = etld1(host)
        if e:
            out.add(e)
    if bare:
        for m in HOST_RE.finditer(b):
            e = etld1(m.group(1).decode("latin-1"))
            if e:
                out.add(e)
        for m in IPV4_RE.finditer(b):
            ip = m.group(1).decode()
            if is_public_ip(ip):
                out.add(ip)
    return out


def utf16_to_bytes(b: bytes) -> bytes:
    """UTF-16LE ASCII metni latin-1 baytlarına indirger (ör. 'h\\0t\\0t\\0p\\0' -> 'http')."""
    return re.sub(rb"([\x20-\x7e])\x00", rb"\1", b)
