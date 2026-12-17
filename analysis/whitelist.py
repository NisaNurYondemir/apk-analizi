"""Android/sistem whitelist'i (hocanın 4. maddesi: normal Android davranışı zararlı sayılmaz).

İki kaynak birleştirilir:
 1) Sabit liste: işletim sistemi ve Google Play hizmetlerinin her koşuda ürettiği arka plan
    (uygulamadan bağımsız). Gerekçe raporda: emülatör tüm cihaz trafiğini yakalar (tcpdump -i any),
    uid bazında ayırmak mümkün değildir.
 2) Kontrol koşuları: ağ ve izin gerektirmeyen zararsız kontrol APK'larının (analysis/control_shas.txt)
    koşusunda görülen alan adları, bellek host'ları, receiver eylemleri ve anonim çalıştırılabilir bölge
    sayısı. Böylece Frida ajanının ve ARM çevirisinin (native bridge) kendi bellek bölgeleri gibi ölçüm
    düzeneğinden kaynaklanan izler de taban olarak düşülür.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from common import ROOT

# (1) Sabit: Android OS + Google Play hizmetleri arka planı (eTLD+1)
SYSTEM_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "android.com", "googleusercontent.com",
    "gvt1.com", "gvt2.com", "gvt3.com", "ggpht.com", "google.internal",
    # Google APIs emülatör imajında önyüklü Google uygulamaları/hizmetlerinin reklam-ölçüm altyapısı.
    # pcap cihaz geneli olduğundan uygulamaya atfedilemez. (firebaseio.com bilerek YOK: C2 olarak kullanılabiliyor.)
    "youtube.com", "googlevideo.com", "ytimg.com", "googleadservices.com", "doubleclick.net",
    "google-analytics.com", "googlesyndication.com", "googletagmanager.com", "app-measurement.com",
}
# Bellekteki stringlerde her süreçte bulunan şema/ad alanı/lisans URL'leri (veri değil, metin)
TEXT_NAMESPACE_DOMAINS = {
    "android.com", "w3.org", "apache.org", "xmlpull.org", "xml.org", "ietf.org", "purl.org",
    "xmlsoap.org", "json-schema.org", "schema.org", "openxmlformats.org", "unicode.org",
    # sertifika (OCSP/CRL/CPS) ve Java/XMP ad alanı metinleri
    "lencr.org", "sun.com", "adobe.com", "ccil.org", "java.com", "oracle.com",
}
# D2: uygulama sürecine Google Play hizmetleri / WebView tarafından yüklenen kod (uygulamanın değil)
D2_PATH_WHITELIST = (
    "/com.google.android.gms/", "/com.google.android.webview/", "/com.android.chrome/",
    "/com.google.android.trichromelibrary", "/app_webview/", "/WebView/",
)
# D3: çekirdeğin/ART'ın adlandırılmış özel bölgeleri
D3_NAME_WHITELIST = {"[vdso]", "[vsyscall]", "[vectors]", "[sigpage]"}

CONTROL_FILE = ROOT / "analysis" / "control_shas.txt"
DEFAULT_CONTROL = ["2bc08df01ac6fb3ff482db03fd0db79dd868924d4456e8774b3f4929186a67d1"]  # hpl.apps.android.math


def control_shas() -> list[str]:
    if CONTROL_FILE.exists():
        s = [l.strip() for l in CONTROL_FILE.read_text().splitlines() if l.strip() and not l.startswith("#")]
        if s:
            return s
    return DEFAULT_CONTROL


@lru_cache(maxsize=1)
def control_baseline() -> dict:
    """Kontrol koşularından taban: alan adları, bellek host'ları, receiver eylemleri, D3 sayısı (medyan)."""
    import statistics
    from dynamic_features import pcap_summary, memory_hosts, dynamic_receivers, maps_stats
    from common import RUNS, run_meta
    doms, mem, recv, d3 = set(), set(), set(), []
    for sha in control_shas():
        d = RUNS / sha
        if not (d / "meta.json").exists():
            continue
        m = run_meta(sha)
        ps = pcap_summary(d / "net.pcap")
        doms |= ps["domains"]
        for lab in ("t060", "t120", "t170"):
            mem |= memory_hosts(d, lab)
        recv |= dynamic_receivers(d / "broadcasts.txt", m.get("package", ""))
        st = maps_stats(d, "t170")
        if st["n_proc"]:
            d3.append(st["anon_x_regions"] / st["n_proc"])
    return {
        "domains": doms - {None},
        "mem_hosts": mem,
        "receivers": recv,
        "d3_per_proc": statistics.median(d3) if d3 else 0.0,
    }
