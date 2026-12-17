# -*- coding: utf-8 -*-
"""
static_extract.py  (BMT-440, Görev I2: statik çıkarıcı)

Her APK için androguard ile statik özellikleri çıkarır ve
data\\static\\<sha256>.json dosyasına yazar. D1–D5 hesapları (I3) dinamik
gözlemleri bu dosyadaki "statikte görünen" kümelerle karşılaştırır.

GÜVENLİK
  * Malware zip'leri (data\\malware_zips\\<sha>.zip, AES, şifre "infected")
    pyzipper ile BELLEKTE okunur; APK diske hiçbir zaman yazılmaz.
  * Bu betik yalnızca Nisa'nın PC'sinde çalışır; dışarı yalnızca JSON çıkar.
  * Zip'ten çıkan baytların SHA-256'sı dosya adındaki sha ile karşılaştırılır
    (hocanın 9. maddesi: SHA-256 eşleştirme). Uyuşmazsa APK işlenmez.

ÇALIŞMA
  * Yalnızca runs\\_index.csv'de son durumu "ok" olan sha'lar işlenir
    (--all-statuses ile hepsi).
  * Çıktısı zaten olan sha'lar atlanır -> yarıda kalırsa tekrar çalıştırmak
    yeterlidir.
  * Her APK ayrı bir alt süreçte, zaman sınırıyla işlenir; bir APK'nın hatası
    ya da takılması koşuyu durdurmaz. Hatalar data\\static\\static_errors.csv'ye.
  * Emülatörlerle paralel çalışabilsin diye süreç düşük öncelikle başlar.

KULLANIM
    python static_extract.py                      (kök = bu dosyanın bir üst klasörü)
    python static_extract.py --root D:\\bmt440
    python static_extract.py --apk C:\\test\\ornek.apk   (tek dosya testi, Işıl'ın PC'si)
    python static_extract.py --sha <sha256>

ÇIKARILANLAR VE DAYANAKLARI
  * İzinler, manifest bileşenleri, intent-filter action'ları: AndroidManifest
    (Android geliştirici dokümantasyonu; Drebin, Arp et al. NDSS 2014 özellik
    kümeleri S1–S4).
  * DEX string havuzu -> URL, host, eTLD+1, IP. eTLD+1 Mozilla Public Suffix
    List ile (tldextract'in pakete gömülü PSL anlık görüntüsü; çevrimdışı ve
    tekrarlanabilir olsun diye ağdan güncel liste çekilmez).
  * resources.arsc string havuzu ve assets içindeki metin dosyaları da taranır;
    aksi halde strings.xml'deki bir sunucu adresi "statikte yok" sayılır ve D1/D4
    yapay olarak şişer.
  * Native .so: yazdırılabilir ASCII dizileri (strings(1) mantığı, en az 6 karakter).
  * API işaretleri: DEX method_id tablosundaki çağrı referansları (sınıf + metod),
    ör. Ldalvik/system/DexClassLoader;-><init>. Dinamik kod yükleme işaretleri
    DyDroid (Qu et al., DSN 2017) tanımını izler.
  * Obfuscation işaretleri: kısa (<=2 karakter) sınıf adı oranı ve tek harfli
    paket segmenti oranı -> ProGuard/R8 tarzı ad karartma
    (Dong et al., SecureComm 2018; Wermke et al., ACSAC 2018).
  * Packer işaretleri: bilinen packer stub sınıf/kütüphane adları (APKiD kural
    setinden derlendi, rednaga/APKiD), assets içinde DEX/ELF/zip imzası taşıyan
    ya da yüksek entropili dosyalar (Lyda & Hamrock, IEEE S&P Magazine 2007),
    manifestte bildirilip DEX'te bulunmayan bileşen sınıfları
    (Duan et al., "Things You May Not Know About Android (Un)Packers", NDSS 2018).
  * APKiD kullanılmadı: APKiD dosya yolu ister, malware APK'larını diske
    yazmamak kuralı nedeniyle sezgisel işaretlerle devam edildi.
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import math
import multiprocessing as mp
import os
import re
import sys
import time
import traceback
import zipfile

SCHEMA_VERSION = 1
ZIP_PASSWORD = b"infected"
DEFAULT_TIMEOUT_S = 300
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# ---------------------------------------------------------------- regex'ler
URL_RE = re.compile(r"(?i)\b((?:https?|wss?|ftp)://[^\s\"'<>\\^`{|}\x00-\x1f]{3,})")
IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
# yalnızca tamamı alan adı biçiminde olan stringler (ör. "api.example.com")
BARE_HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")

# Ters alan adı biçimindeki Java paket/sınıf adlarını bare host sanmamak için
# Dosya adı uzantısı olarak da kullanılan TLD'ler (".java", ".zip", ".mov" ...):
# "AbsSavedState.java" gibi stringler alan adı sayılmasın.
FILE_EXT_SUFFIXES = {"java", "kt", "class", "xml", "json", "png", "jpg", "jpeg", "gif", "webp", "txt",
                     "so", "dex", "apk", "jar", "zip", "js", "html", "htm", "css", "properties", "gz",
                     "mp3", "mp4", "mov", "ogg", "wav", "db", "dat", "bin", "md", "py", "sh", "smali",
                     "pro", "cfg", "conf", "ini", "log", "tmp", "bak", "ttf", "otf", "svg", "pdf", "proto",
                     "aidl", "kts", "gradle", "yaml", "yml", "csv", "sql", "lock", "app", "dev", "page",
                     "store", "run", "data", "link", "new", "download", "zone", "img", "id", "name",
                     "version", "type", "status", "error", "test", "debug", "main", "android"}
JAVA_PKG_PREFIXES = ("com.", "org.", "net.", "io.", "android.", "androidx.", "java.", "javax.",
                     "kotlin.", "kotlinx.", "dalvik.", "me.", "de.", "edu.", "gov.")

# Kısa sınıf adı oranında dışarıda bırakılan kütüphane önekleri
LIB_PREFIXES = ("Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/",
                "Lcom/google/", "Lorg/json/", "Lorg/apache/", "Lorg/xmlpull/", "Lorg/w3c/",
                "Lokhttp3/", "Lokio/", "Lretrofit2/", "Ldalvik/", "Lsun/", "L_COROUTINE/",
                "Lcom/squareup/", "Lio/reactivex/", "Lorg/intellij/", "Lorg/jetbrains/")

# DEX method_id referansları: (sınıf tanımlayıcısı, metod adı kümesi ya da None=hepsi)
API_MARKERS = {
    "dexclassloader":         ("Ldalvik/system/DexClassLoader;", None),
    "pathclassloader":        ("Ldalvik/system/PathClassLoader;", None),
    "inmemorydexclassloader": ("Ldalvik/system/InMemoryDexClassLoader;", None),
    "basedexclassloader":     ("Ldalvik/system/BaseDexClassLoader;", None),
    "dexfile_loaddex":        ("Ldalvik/system/DexFile;", {"loadDex", "<init>", "loadClass"}),
    "system_loadlibrary":     ("Ljava/lang/System;", {"loadLibrary"}),
    "system_load":            ("Ljava/lang/System;", {"load"}),
    "runtime_load":           ("Ljava/lang/Runtime;", {"load", "loadLibrary"}),
    "reflection_invoke":      ("Ljava/lang/reflect/Method;", {"invoke"}),
    "class_forname":          ("Ljava/lang/Class;", {"forName"}),
    "class_getmethod":        ("Ljava/lang/Class;", {"getMethod", "getDeclaredMethod"}),
    "runtime_exec":           ("Ljava/lang/Runtime;", {"exec"}),
    "processbuilder":         ("Ljava/lang/ProcessBuilder;", {"start", "<init>"}),
    "cipher":                 ("Ljavax/crypto/Cipher;", {"doFinal", "getInstance"}),
    "register_receiver":      ("Landroid/content/Context;", {"registerReceiver"}),
}

# Bilinen packer stub'ları (APKiD packer kurallarından derlendi)
PACKER_SIGNATURES = {
    "Jiagu (Qihoo 360)":   {"libs": ["libjiagu"], "classes": ["Lcom/stub/StubApp;", "Lcom/qihoo/util/"]},
    "Bangcle/SecNeo":      {"libs": ["libsecexe", "libsecmain", "libdexhelper", "libsecpreload"],
                            "classes": ["Lcom/secneo/apkwrapper/", "Lcom/secshell/"]},
    "Tencent Legu":        {"libs": ["libshella", "libshellx", "liblegudb", "libtup"],
                            "classes": ["Lcom/tencent/StubShell/", "Lcom/tencent/bugly/legu/"]},
    "Ijiami":              {"libs": ["libexec.so", "libexecmain", "libijmdatas"],
                            "classes": ["Ls/h/e/l/l/", "Lcom/shell/"]},
    "Alibaba":             {"libs": ["libmobisec", "libsgmain"], "classes": ["Lcom/ali/mobisecenhance/"]},
    "Baidu":               {"libs": ["libbaiduprotect"], "classes": ["Lcom/baidu/protect/"]},
    "NQ Shield":           {"libs": ["libnqshield"], "classes": ["Lcom/nqshield/"]},
    "NetEase":             {"libs": ["libnesec"], "classes": ["Lcom/netease/nis/wrapper/"]},
    "DexProtector":        {"libs": ["libdexprotector", "libdp.so"], "classes": ["Lcom/dexprotector/"]},
    "AppGuard":            {"libs": ["libapkprotect"], "classes": ["Lcom/inka/appguard/"]},
    "Jiagu Kiwi/Apktool+": {"libs": ["libkiwicrash", "libkiwi"], "classes": []},
}

# Assets içindeki dosyalar için entropi eşiği (bit/bayt). Lyda & Hamrock (2007)
# şifreli/paketlenmiş bölümler için ~7.2 bit/bayt eşiğini kullanır. Zaten
# sıkıştırılmış biçimler (png, jpg, zip, ogg...) imzalarıyla dışarıda bırakılır.
ENTROPY_THRESHOLD = 7.2
ENTROPY_MIN_SIZE = 1024

# Hafif özet bayrakları (I6 alt küme analizi için). Eşikler sezgiseldir, ham
# ölçümler de JSON'da durur; analizde eşik değiştirilebilir.
OBF_SHORT_CLASS_RATIO = 0.30     # uygulama sınıflarının >=%30'u 1-2 karakterli ad
PACKED_MISSING_COMPONENT_RATIO = 0.50

MAGIC = [
    (b"dex\n", "dex"), (b"\x7fELF", "elf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"RIFF", "riff"), (b"OggS", "ogg"),
    (b"ID3", "mp3"), (b"\x1f\x8b", "gzip"), (b"7z\xbc\xaf", "7z"), (b"Rar!", "rar"),
    (b"\x03\x00\x08\x00", "axml"), (b"\x02\x00\x0c\x00", "arsc"), (b"wOFF", "woff"),
    (b"\x00\x01\x00\x00", "ttf"), (b"OTTO", "otf"), (b"SQLite format 3", "sqlite"),
    (b"\xca\xfe\xba\xbe", "class"), (b"%PDF", "pdf"), (b"{", "json?"), (b"<", "xml/html?"),
]
COMPRESSED_TYPES = {"zip", "png", "jpg", "gif", "riff", "ogg", "mp3", "gzip", "7z", "rar", "woff",
                    "ttf", "otf", "pdf"}
TEXT_EXT = (".json", ".js", ".html", ".htm", ".xml", ".txt", ".properties", ".cfg", ".conf", ".ini", ".yml", ".yaml")
CODE_EXT = (".dex", ".jar", ".apk", ".so", ".zip", ".odex", ".vdex", ".oat", ".bin", ".dat")


# ================================================================ yardımcılar
def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def shannon_entropy(b):
    """Shannon entropisi, bit/bayt (Shannon 1948)."""
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def sniff(b):
    for m, t in MAGIC:
        if b.startswith(m):
            return t
    return "unknown"


_TLD = None


def tld():
    """Gömülü PSL anlık görüntüsüyle tldextract (ağ erişimi yok, tekrarlanabilir)."""
    global _TLD
    if _TLD is None:
        import tldextract
        _TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    return _TLD


def etld1(host):
    """eTLD+1 (registrable domain), Mozilla Public Suffix List."""
    host = (host or "").strip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    r = tld()(host)
    if not r.suffix or not r.domain:
        return ""
    return f"{r.domain}.{r.suffix}"


def valid_ipv4(s):
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        return None
    return ip


def host_of(url):
    m = re.match(r"(?i)^[a-z]+://([^/:?#@\s]+@)?(\[[^\]]+\]|[^/:?#\s]+)", url)
    return m.group(2).strip("[]").lower() if m else ""


class NetStrings:
    """Bir kaynaktan (dex, arsc, assets, native) URL/host/domain/IP toplar."""

    def __init__(self):
        self.urls, self.hosts, self.ips, self.bare = set(), set(), set(), set()

    def feed(self, s):
        if not s:
            return
        if "://" in s:
            for u in URL_RE.findall(s):
                u = u.rstrip(".,;)]}")
                self.urls.add(u)
                h = host_of(u)
                if h:
                    if valid_ipv4(h):
                        self.ips.add(h)
                    else:
                        self.hosts.add(h)
        if "." in s:
            for ip in IPV4_RE.findall(s):
                if valid_ipv4(ip):
                    self.ips.add(ip)
            # Çıplak alan adı: tamamı küçük harf, Java paket adı biçiminde değil,
            # son eki dosya uzantısı olarak da kullanılan bir TLD değil.
            if BARE_HOST_RE.match(s) and s == s.lower() and not s.startswith(JAVA_PKG_PREFIXES):
                if s.rsplit(".", 1)[-1] not in FILE_EXT_SUFFIXES and etld1(s):
                    self.bare.add(s)

    def to_json(self):
        hosts = self.hosts | self.bare
        doms = {etld1(h) for h in hosts}
        doms.discard("")
        ips = sorted(self.ips)
        return {
            "urls": sorted(self.urls),
            "hosts": sorted(self.hosts),
            "bare_hosts": sorted(self.bare),
            "domains": sorted(doms),
            "ips": ips,
            "ips_public": [i for i in ips if valid_ipv4(i).is_global],
        }


# ================================================================ girdi okuma
def read_malware_zip(path, sha):
    """MalwareBazaar AES zip'i bellekte açar; içindeki APK baytlarını döndürür."""
    import pyzipper
    with pyzipper.AESZipFile(path) as z:
        z.setpassword(ZIP_PASSWORD)
        names = [n for n in z.namelist() if not n.endswith("/")]
        if not names:
            raise ValueError("zip boş")
        # tercihen <sha>.apk, yoksa en büyük üye
        pick = next((n for n in names if sha in n.lower()), None)
        if pick is None:
            pick = max(names, key=lambda n: z.getinfo(n).file_size)
        return z.read(pick)


def split_bundle(data):
    """
    .xapk / .apks (parçalı) paketini tanır. Dönüş: [(ad, apk_bayt), ...]
    Tek APK ise [("base.apk", data)].
    """
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("APK zip biçiminde değil")
    names = z.namelist()
    if "AndroidManifest.xml" in names:
        return [("base.apk", data)]
    inner = [n for n in names if n.lower().endswith(".apk")]
    if not inner:
        raise ValueError("AndroidManifest.xml ve iç APK yok")
    out = [(n, z.read(n)) for n in inner]
    # base önce gelsin: adı base.apk olan ya da config.* olmayan en büyük
    out.sort(key=lambda x: (0 if os.path.basename(x[0]).lower() == "base.apk" else
                            1 if not os.path.basename(x[0]).lower().startswith(("config.", "split_config"))
                            else 2, -len(x[1])))
    return out


# ================================================================ çıkarım
def class_simple_name(desc):
    # "Lcom/a/b/C$1;" -> "C"
    n = desc[1:-1] if desc.startswith("L") and desc.endswith(";") else desc
    n = n.rsplit("/", 1)[-1]
    return n.split("$", 1)[0]


def androguard_classes():
    """androguard 4.x ve 3.x ile uyumlu içe aktarma (.venv'deki sürüme dokunmamak için)."""
    try:
        from loguru import logger
        logger.remove()  # androguard 4 çok ayrıntılı log basar
    except Exception:
        pass
    try:
        from androguard.core.apk import APK
        from androguard.core.dex import DEX
    except ImportError:  # androguard 3.x
        import logging
        logging.getLogger("androguard").setLevel(logging.ERROR)
        from androguard.core.bytecodes.apk import APK
        from androguard.core.bytecodes.dvm import DalvikVMFormat as DEX
    return APK, DEX


def method_refs(d):
    """DEX method_id tablosu (çağrılan/referans verilen tüm metodlar)."""
    try:
        return d.get_methods_id_item().get_obj()      # androguard 4
    except Exception:
        pass
    try:
        return d.methods.methods                       # androguard 3
    except Exception:
        return []


# ------------------------------------------------------------------ APKiD
# APKiD (RedNaga, https://github.com/rednaga/APKiD): YARA kurallarıyla packer, protector,
# obfuscator, anti-VM, compiler ve manipulator tespiti. Dosya yolu yerine bellekteki baytlar
# Scanner.scan_file_obj(BytesIO) ile taranır: malware APK'sı diske yazılmaz.
# Kurulu değilse alan None kalır ve yalnız kendi sezgisel işaretlerimiz kullanılır.
APKID_PACKED_TAGS = {"packer", "protector", "dropper"}
APKID_OBF_TAGS = {"obfuscator"}
_APKID = {}


def apkid_scan(data):
    try:
        if "scanner" not in _APKID:
            from apkid.apkid import Scanner, Options
            from apkid.rules import RulesManager
            _APKID["scanner"] = Scanner(RulesManager().load(), Options(timeout=60, scan_depth=2))
            try:
                import apkid as _a
                _APKID["version"] = getattr(_a, "__version__", "")
            except Exception:
                _APKID["version"] = ""
        sc = _APKID["scanner"]
    except Exception as e:  # APKiD/yara kurulu değil
        return {"ok": False, "error": f"APKiD yok: {e.__class__.__name__}: {e}"[:200]}
    import contextlib
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            res = sc.scan_file_obj(io.BytesIO(data), "base.apk")
    except Exception as e:
        return {"ok": False, "error": f"{e.__class__.__name__}: {e}"[:200], "version": _APKID.get("version")}
    cats = {}
    for entry, matches in (res or {}).items():
        for m in matches:
            for tag in (m.tags or ["diger"]):
                cats.setdefault(tag, set()).add(m.meta.get("description") or m.rule)
    cats = {k: sorted(v) for k, v in cats.items()}
    return {"ok": True, "version": _APKID.get("version"), "categories": cats,
            "packed": bool(APKID_PACKED_TAGS & set(cats)), "obfuscated": bool(APKID_OBF_TAGS & set(cats))}



def analyze_bytes(sha, source, data):
    import androguard
    APK, DEX = androguard_classes()

    t0 = time.time()
    parts = split_bundle(data)
    base_name, base_bytes = parts[0]
    a = APK(base_bytes, raw=True)

    res = {
        "schema_version": SCHEMA_VERSION,
        "sha256": sha,
        "source": source,
        "analyzed_at": now_iso(),
        "tool_versions": {"androguard": getattr(androguard, "__version__", "?"),
                          "python": sys.version.split()[0]},
        "input": {"size": len(data), "kind": "apk" if len(parts) == 1 else "bundle",
                  "parts": [n for n, _ in parts]},
    }
    try:
        import tldextract
        res["tool_versions"]["tldextract_psl_snapshot"] = tldextract.__version__
    except Exception:
        pass

    # ---------------- manifest
    xml = a.get_android_manifest_xml()
    app_el = xml.find("application") if xml is not None else None
    app_class = app_el.get(ANDROID_NS + "name") if app_el is not None else None
    if app_class and app_class.startswith("."):
        app_class = (a.get_package() or "") + app_class
    comps = {
        "activities": sorted(set(a.get_activities() or [])),
        "services": sorted(set(a.get_services() or [])),
        "receivers": sorted(set(a.get_receivers() or [])),
        "providers": sorted(set(a.get_providers() or [])),
    }
    intent_filters = {}
    receiver_actions = set()
    for kind, key in (("activity", "activities"), ("service", "services"), ("receiver", "receivers")):
        for name in comps[key]:
            try:
                f = a.get_intent_filters(kind, name) or {}
            except Exception:
                f = {}
            if f:
                # "data" gibi alanlar dict listesi olabilir -> metne çevirip tekilleştir
                intent_filters.setdefault(kind, {})[name] = {k: _uniq_list(v) for k, v in f.items()}
                if kind == "receiver":
                    receiver_actions.update(x for x in f.get("action", []) if isinstance(x, str))

    def _int(x):
        try:
            return int(x)
        except Exception:
            return None

    res.update({
        "package": a.get_package(),
        "app_name": _safe(a.get_app_name),
        "version_name": _safe(a.get_androidversion_name),
        "min_sdk": _int(_safe(a.get_min_sdk_version)),
        "target_sdk": _int(_safe(a.get_target_sdk_version)),
        "application_class": app_class,
        "permissions": sorted(set(a.get_permissions() or [])),
        "components": comps,
        "n_components": {k: len(v) for k, v in comps.items()},
        "intent_filters": intent_filters,
        "receiver_actions": sorted(receiver_actions),
    })

    # ---------------- DEX (tüm parçalardaki tüm dex'ler)
    net_dex = NetStrings()
    class_names = set()
    api_counts = {k: 0 for k in API_MARKERS}
    n_strings = n_method_refs = n_dex = 0
    apks = [a] + [APK(b, raw=True) for _, b in parts[1:]]
    for ap in apks:
        for dex_bytes in ap.get_all_dex():
            n_dex += 1
            try:
                d = DEX(dex_bytes)
            except Exception as e:
                res.setdefault("warnings", []).append(f"DEX ayrıştırılamadı: {e}")
                continue
            for s in d.get_strings():
                n_strings += 1
                net_dex.feed(s if isinstance(s, str) else str(s))
            for c in d.get_classes():
                class_names.add(c.get_name())
            for m in method_refs(d):
                n_method_refs += 1
                cn, mn = m.get_class_name(), m.get_name()
                for key, (cls, names) in API_MARKERS.items():
                    if cn == cls and (names is None or mn in names):
                        api_counts[key] += 1
    res["dex"] = {"count": n_dex, "n_strings": n_strings, "n_classes": len(class_names),
                  "n_method_refs": n_method_refs}
    res["api"] = {"counts": api_counts, "present": {k: v > 0 for k, v in api_counts.items()}}

    # ---------------- resources.arsc string havuzu
    net_res = NetStrings()
    try:
        arsc = a.get_android_resources()
        sp = getattr(arsc, "stringpool_main", None)
        if sp is not None:
            for i in range(sp.stringCount):
                net_res.feed(sp.getString(i))
    except Exception as e:
        res.setdefault("warnings", []).append(f"arsc okunamadı: {e}")

    # ---------------- dosyalar: assets, res, native, kod benzeri dosyaların hash'leri
    net_assets = NetStrings()
    net_native = NetStrings()
    assets, native_libs, code_files = [], [], []
    res_ext = {}
    other_top = []
    for pname, pbytes in parts:
        zf = zipfile.ZipFile(io.BytesIO(pbytes))
        for info in zf.infolist():
            n = info.filename
            if n.endswith("/"):
                continue
            low = n.lower()
            if low.startswith("res/"):
                ext = os.path.splitext(low)[1] or "(yok)"
                res_ext[ext] = res_ext.get(ext, 0) + 1
                if not low.startswith("res/raw/"):
                    continue
            is_assets = low.startswith("assets/") or low.startswith("res/raw/")
            is_lib = low.startswith("lib/") and low.endswith(".so")
            is_code_ext = low.endswith(CODE_EXT)
            top_level_dex = low.startswith("classes") and low.endswith(".dex") and "/" not in low
            if not (is_assets or is_lib or is_code_ext) or top_level_dex:
                if "/" not in n and not low.startswith(("classes", "androidmanifest", "resources.arsc")):
                    other_top.append(n)
                continue
            try:
                b = zf.read(info)
            except Exception as e:
                res.setdefault("warnings", []).append(f"{n} okunamadı: {e}")
                continue
            typ = sniff(b[:16])
            h = sha256_bytes(b)
            if typ in ("dex", "elf", "zip", "class") or is_code_ext:
                code_files.append({"path": n, "part": pname, "size": len(b), "type": typ, "sha256": h})
            if is_lib:
                abi = low.split("/")[1] if low.count("/") >= 2 else ""
                native_libs.append({"path": n, "abi": abi, "size": len(b), "sha256": h})
                for run in ASCII_RUN_RE.findall(b[:64 * 1024 * 1024]):
                    net_native.feed(run.decode("ascii", "ignore"))
                continue
            if is_assets:
                ent = shannon_entropy(b[:4 * 1024 * 1024])
                assets.append({"path": n, "size": len(b), "type": typ, "entropy": round(ent, 3)})
                if low.endswith(TEXT_EXT) or typ in ("json?", "xml/html?"):
                    if len(b) <= 5 * 1024 * 1024:
                        txt = b.decode("utf-8", "ignore")
                        for tok in re.split(r"[\s\"'<>,;()\[\]{}]+", txt):
                            net_assets.feed(tok)

    res["files"] = {
        "assets": assets,
        "n_assets": len(assets),
        "res_ext_counts": dict(sorted(res_ext.items())),
        "other_top_level": sorted(other_top),
        "code_files": code_files,     # D2: APK içindeki kod dosyalarının hash'leri
    }
    res["native"] = {"libs": native_libs, "n_libs": len(native_libs),
                     "abis": sorted({l["abi"] for l in native_libs if l["abi"]}),
                     **{f"net_{k}": v for k, v in net_native.to_json().items()}}

    # ---------------- ağ stringleri: kaynak bazında + birleşik statik küme
    by_src = {"dex": net_dex.to_json(), "arsc": net_res.to_json(),
              "assets": net_assets.to_json(), "native": net_native.to_json()}
    union = {}
    for k in ("urls", "hosts", "bare_hosts", "domains", "ips", "ips_public"):
        union[k] = sorted(set().union(*[set(v[k]) for v in by_src.values()]))
    res["network_static"] = union                    # D1/D4 için statik küme
    res["network_static_by_source"] = {s: {k: len(v) for k, v in d.items()} for s, d in by_src.items()}

    # ---------------- obfuscation / packer işaretleri
    app_classes = [c for c in class_names if not c.startswith(LIB_PREFIXES)]
    short = [c for c in app_classes if len(class_simple_name(c)) <= 2]
    seg_total = seg_single = 0
    for c in app_classes:
        segs = c[1:-1].split("/")[:-1]
        seg_total += len(segs)
        seg_single += sum(1 for s in segs if len(s) == 1)
    short_ratio = len(short) / len(app_classes) if app_classes else 0.0
    seg_ratio = seg_single / seg_total if seg_total else 0.0

    dexlike_assets = [x["path"] for x in assets if x["type"] in ("dex", "elf", "zip", "class")
                      and not x["path"].lower().endswith((".png", ".jpg", ".webp"))]
    high_ent = [x["path"] for x in assets if x["entropy"] >= ENTROPY_THRESHOLD
                and x["size"] >= ENTROPY_MIN_SIZE and x["type"] not in COMPRESSED_TYPES]

    lib_names = [os.path.basename(l["path"]).lower() for l in native_libs]
    packer_hits = []
    for pname, sig in PACKER_SIGNATURES.items():
        hit_l = [ln for ln in lib_names if any(ln.startswith(p) or ln == p for p in sig["libs"])]
        hit_c = [p for p in sig["classes"] if any(c.startswith(p) for c in class_names)]
        if hit_l or hit_c:
            packer_hits.append({"packer": pname, "libs": hit_l, "classes": hit_c})

    def to_desc(name):
        return "L" + name.replace(".", "/") + ";"
    declared = [n for k in ("activities", "services", "receivers", "providers") for n in comps[k]]
    own = [n for n in declared if a.get_package() and n.startswith(a.get_package())]
    missing = [n for n in own if to_desc(n) not in class_names]
    missing_ratio = len(missing) / len(own) if own else 0.0
    app_class_missing = bool(app_class) and to_desc(app_class) not in class_names

    obf = {
        "n_app_classes": len(app_classes),
        "short_class_ratio": round(short_ratio, 4),
        "single_letter_pkg_segment_ratio": round(seg_ratio, 4),
        "assets_dex_like": dexlike_assets,
        "assets_high_entropy": high_ent,
        "packer_hits": packer_hits,
        "own_components_declared": len(own),
        "own_components_missing_in_dex": missing,
        "missing_component_ratio": round(missing_ratio, 4),
        "application_class_missing_in_dex": app_class_missing,
        "apkid": apkid_scan(data),
    }
    obf["flag_obfuscated"] = short_ratio >= OBF_SHORT_CLASS_RATIO
    obf["flag_packed"] = bool(packer_hits) or bool(dexlike_assets) or app_class_missing \
        or missing_ratio >= PACKED_MISSING_COMPONENT_RATIO
    obf["thresholds"] = {"short_class_ratio": OBF_SHORT_CLASS_RATIO,
                         "missing_component_ratio": PACKED_MISSING_COMPONENT_RATIO,
                         "entropy_bits_per_byte": ENTROPY_THRESHOLD}
    res["obfuscation"] = obf
    res["elapsed_s"] = round(time.time() - t0, 2)
    return res


def _uniq_list(v):
    if not isinstance(v, (list, tuple, set)):
        v = [v]
    out = set()
    for x in v:
        out.add(x if isinstance(x, str) else json.dumps(x, sort_keys=True, ensure_ascii=False, default=str))
    return sorted(out)


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None


# ================================================================ iş akışı
def load_input(job):
    """job: dict(sha, source, path, kind). Dönüş: APK baytları (bellekte)."""
    if job["kind"] == "malware_zip":
        data = read_malware_zip(job["path"], job["sha"])
    else:
        with open(job["path"], "rb") as f:
            data = f.read()
    return data


def worker(job, out_path, q):
    """Alt süreç: tek APK'yı işler, JSON'u atomik yazar, sonucu kuyruğa koyar."""
    stage = "read"
    try:
        data = load_input(job)
        stage = "sha256"
        got = sha256_bytes(data)
        verified = None
        if job.get("verify_sha", True):
            if got != job["sha"]:
                # Parçalı (xapk) benign paketlerde sha base.apk'ya ait olabilir
                ok_part = False
                if job["kind"] == "file":
                    try:
                        ok_part = any(sha256_bytes(b) == job["sha"] for _, b in split_bundle(data))
                    except Exception:
                        ok_part = False
                if not ok_part:
                    raise ValueError(f"SHA-256 uyuşmuyor: dosya={got}")
            verified = True
        stage = "analyze"
        res = analyze_bytes(job["sha"], job["source"], data)
        res["input"]["sha256_verified"] = verified
        res["input"]["sha256_actual"] = got
        del data
        stage = "write"
        tmp = out_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
        os.replace(tmp, out_path)
        q.put(("ok", stage, f"{res['elapsed_s']} sn"))
    except Exception as e:
        tb = traceback.extract_tb(e.__traceback__)
        where = f" @ {os.path.basename(tb[-1].filename)}:{tb[-1].lineno}" if tb else ""
        q.put(("error", stage, f"{type(e).__name__}: {e}{where}"[:500]))


def run_job(job, out_path, timeout_s):
    q = mp.Queue()
    p = mp.Process(target=worker, args=(job, out_path, q), daemon=True)
    t = time.time()
    p.start()
    p.join(timeout_s)
    if p.is_alive():
        p.terminate()
        p.join(5)
        return "error", "timeout", f"{timeout_s} sn içinde bitmedi", time.time() - t
    try:
        st, stage, msg = q.get(timeout=5)
    except Exception:
        st, stage, msg = "error", "crash", f"alt süreç çıktı vermedi (exitcode={p.exitcode})"
    return st, stage, msg, time.time() - t


def last_status(index_path):
    last = {}
    with open(index_path, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            s = (r.get("sha256") or "").strip().lower()
            if s:
                last[s] = r
    return last


def find_input(root, sha, source):
    mz = os.path.join(root, "data", "malware_zips", f"{sha}.zip")
    if source == "malware":
        return (mz, "malware_zip") if os.path.exists(mz) else (None, None)
    for d in ("benign_apks", "control_apks"):
        for ext in (".apk", ".xapk", ".apks", ".apkm"):
            p = os.path.join(root, "data", d, sha + ext)
            if os.path.exists(p):
                return p, "file"
    if os.path.exists(mz):  # kaynak etiketi eksikse son çare
        return mz, "malware_zip"
    return None, None


def append_error(path, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["sha256", "source", "stage", "error", "time"])
        w.writerow(row)


def lower_priority():
    try:
        if os.name == "nt":
            import ctypes
            BELOW_NORMAL = 0x00004000
            ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), BELOW_NORMAL)
        else:
            os.nice(10)
    except Exception:
        pass


def log(msg, fh=None):
    line = f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    if fh:
        fh.write(line + "\n")
        fh.flush()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="BMT-440 statik çıkarıcı (I2)")
    ap.add_argument("--root", default=os.path.dirname(here),
                    help="proje kökü (runs\\ ve data\\ burada). Varsayılan: bu dosyanın üst klasörü")
    ap.add_argument("--out", default=None, help="çıktı klasörü (varsayılan <root>\\data\\static)")
    ap.add_argument("--apk", action="append", help="tek dosya modu: APK/XAPK yolu (birden çok verilebilir)")
    ap.add_argument("--sha", action="append", help="yalnızca bu sha'lar")
    ap.add_argument("--all-statuses", action="store_true", help="ok olmayanları da işle")
    ap.add_argument("--include-controls", action="store_true", help="source=file (kontrol) koşularını da işle")
    ap.add_argument("--force", action="store_true", help="çıktısı olanları yeniden üret")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="APK başına süre sınırı (sn)")
    ap.add_argument("--log", default=None, help="log dosyası")
    a = ap.parse_args()

    lower_priority()
    out_dir = a.out or os.path.join(a.root, "data", "static")
    os.makedirs(out_dir, exist_ok=True)
    err_csv = os.path.join(out_dir, "static_errors.csv")
    fh = open(a.log, "a", encoding="utf-8") if a.log else None

    jobs = []
    if a.apk:
        for p in a.apk:
            with open(p, "rb") as f:
                sha = sha256_bytes(f.read())
            jobs.append({"sha": sha, "source": "manual", "path": p, "kind": "file", "verify_sha": False})
    else:
        idx_path = os.path.join(a.root, "runs", "_index.csv")
        if not os.path.exists(idx_path):
            log(f"HATA: {idx_path} yok. --root doğru mu?", fh)
            return 2
        idx = last_status(idx_path)
        wanted = {s.lower() for s in a.sha} if a.sha else None
        for sha, r in idx.items():
            if wanted and sha not in wanted:
                continue
            src = (r.get("source") or "").strip()
            if not a.all_statuses and (r.get("status") or "").strip() != "ok":
                continue
            if src not in ("malware", "benign") and not a.include_controls:
                continue
            path, kind = find_input(a.root, sha, src)
            jobs.append({"sha": sha, "source": src, "path": path, "kind": kind})

    total = len(jobs)
    done = skipped = errors = missing = 0
    log(f"Başlıyor: {total} APK, çıktı {out_dir}", fh)
    for i, job in enumerate(jobs, 1):
        out_path = os.path.join(out_dir, f"{job['sha']}.json")
        if os.path.exists(out_path) and not a.force:
            skipped += 1
            continue
        if not job["path"]:
            missing += 1
            append_error(err_csv, [job["sha"], job["source"], "input", "girdi dosyası bulunamadı", now_iso()])
            log(f"{i}/{total} {job['sha'][:12]} GİRDİ YOK", fh)
            continue
        st, stage, msg, el = run_job(job, out_path, a.timeout)
        if st == "ok":
            done += 1
            log(f"{i}/{total} {job['sha'][:12]} ({job['source']}) tamam {el:.1f} sn", fh)
        else:
            errors += 1
            append_error(err_csv, [job["sha"], job["source"], stage, msg, now_iso()])
            log(f"{i}/{total} {job['sha'][:12]} ({job['source']}) HATA [{stage}] {msg}", fh)
    log(f"BİTTİ. yeni={done} atlanan(zaten var)={skipped} hata={errors} girdi_yok={missing} toplam={total}", fh)
    if fh:
        fh.close()
    return 0


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
