"""Statik çıkarım: DEX, Manifest, assets, resources, native libs (hocanın 1. maddesi) + APKiD.

APK baytları bellekte işlenir (malware zip'i diske açılmaz). Çıktı: analysis/out/static.jsonl
(her satır bir APK; kaldığı yerden devam eder).

Kullanım: python static_extract.py [--workers 4] [--only-runs] [--limit N]
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import logging
import math
import os
import re
import struct
import sys
import time
import traceback
import zipfile
from concurrent.futures import ProcessPoolExecutor, as_completed

from common import OUT, hosts_from_bytes, labels, load_apk, ok_runs, utf16_to_bytes

STATIC_OUT = OUT / "static.jsonl"

# DEX string havuzunda aranan API/sınıf izleri (Dalvik tür tanımlayıcıları ve yöntem adları string havuzundadır).
API_MARKERS = {
    "api_dexclassloader": [b"Ldalvik/system/DexClassLoader;"],
    "api_pathclassloader": [b"Ldalvik/system/PathClassLoader;"],
    "api_inmemorydexclassloader": [b"Ldalvik/system/InMemoryDexClassLoader;"],
    "api_baseclassloader": [b"Ldalvik/system/BaseDexClassLoader;"],
    "api_loadlibrary": [b"loadLibrary"],
    "api_reflection": [b"Ljava/lang/reflect/Method;", b"getDeclaredMethod"],
    "api_class_forname": [b"forName"],
    "api_runtime_exec": [b"Ljava/lang/Runtime;", b"Ljava/lang/ProcessBuilder;"],
    "api_crypto_cipher": [b"Ljavax/crypto/Cipher;"],
    "api_base64": [b"Landroid/util/Base64;", b"Ljava/util/Base64;"],
    "api_sms_send": [b"sendTextMessage", b"sendMultipartTextMessage"],
    "api_telephony_id": [b"getDeviceId", b"getSubscriberId", b"getImei", b"getLine1Number"],
    "api_accessibility": [b"Landroid/accessibilityservice/AccessibilityService;"],
    "api_device_admin": [b"Landroid/app/admin/DevicePolicyManager;"],
    "api_package_installer": [b"Landroid/content/pm/PackageInstaller;"],
    "api_webview_js": [b"addJavascriptInterface"],
    "api_register_receiver": [b"registerReceiver"],
    "api_socket": [b"Ljava/net/Socket;"],
    "api_http": [b"Ljava/net/HttpURLConnection;", b"Lokhttp3/OkHttpClient;"],
    "api_su_binary": [b"/system/bin/su", b"/system/xbin/su"],
    "api_emulator_check": [b"goldfish", b"ro.kernel.qemu", b"generic_x86"],
}

DEX_MAGIC = b"dex\n"
ZIP_MAGIC = b"PK\x03\x04"
ELF_MAGIC = b"\x7fELF"


def _uleb(b: bytes, p: int) -> tuple[int, int]:
    r = s = 0
    while True:
        x = b[p]; p += 1
        r |= (x & 0x7F) << s
        if x < 0x80:
            return r, p
        s += 7


def dex_strings(d: bytes) -> tuple[list[bytes], dict]:
    """DEX string_ids tablosunu doğrudan okur (DEX biçim belgesi). MUTF-8 bayt olarak döner."""
    info = {}
    if len(d) < 0x70 or not d.startswith(DEX_MAGIC):
        return [], info
    n, off = struct.unpack_from("<II", d, 0x38)
    info["dex_methods"] = struct.unpack_from("<I", d, 0x58)[0]
    info["dex_classes"] = struct.unpack_from("<I", d, 0x60)[0]
    out = []
    for i in range(min(n, 2_000_000)):
        try:
            so = struct.unpack_from("<I", d, off + 4 * i)[0]
            ln, p = _uleb(d, so)
            e = d.find(b"\x00", p)
            out.append(d[p:e if e != -1 else p + ln * 3])
        except (struct.error, IndexError):
            break
    return out, info


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = [0] * 256
    for x in b:
        c[x] += 1
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c if v)


@contextlib.contextmanager
def _quiet():
    with open(os.devnull, "w") as dn, contextlib.redirect_stdout(dn), contextlib.redirect_stderr(dn):
        yield


_APKID = None


def apkid_scan(data: bytes) -> dict:
    """APKiD (yara kuralları) bellekte: packer/obfuscator/anti_vm/... etiketleri."""
    global _APKID
    from apkid.apkid import Options, Scanner
    from apkid.rules import RulesManager
    if _APKID is None:
        _APKID = Scanner(RulesManager().load(), Options(timeout=30, scan_depth=2))
    with _quiet():
        res = _APKID.scan_file_obj(io.BytesIO(data), "sample.apk")
    cats: dict[str, set] = {}
    for _name, matches in res.items():
        for m in matches:
            desc = m.meta.get("description", m.rule)
            for t in m.tags:
                if t in ("file_type", "tracker"):
                    continue
                cats.setdefault(t, set()).add(desc)
    return {k: sorted(v) for k, v in cats.items()}


def manifest_info(a) -> dict:
    """androguard APK nesnesinden manifest: izinler, bileşenler, receiver intent-filter eylemleri."""
    ns = "{http://schemas.android.com/apk/res/android}"
    recv_actions, acc_services, admin_receivers = set(), 0, 0
    for r in a.get_receivers():
        f = a.get_intent_filters("receiver", r) or {}
        recv_actions |= set(f.get("action", []))
    try:
        xml = a.get_android_manifest_xml()
        for s in xml.iter("service"):
            if s.get(ns + "permission") == "android.permission.BIND_ACCESSIBILITY_SERVICE":
                acc_services += 1
        for r in xml.iter("receiver"):
            if r.get(ns + "permission") == "android.permission.BIND_DEVICE_ADMIN":
                admin_receivers += 1
    except Exception:
        pass
    perms = sorted(set(a.get_permissions()))
    try:
        details = a.get_details_permissions()
        dangerous = sum(1 for p in perms if str(details.get(p, [""])[0]).startswith("dangerous"))
    except Exception:
        dangerous = None
    try:
        tsdk = int(a.get_target_sdk_version() or 0)
        msdk = int(a.get_min_sdk_version() or 0)
    except (TypeError, ValueError):
        tsdk = msdk = 0
    return {
        "package": a.get_package(),
        "permissions": perms,
        "n_permissions": len(perms),
        "n_dangerous_permissions": dangerous,
        "n_activities": len(a.get_activities()),
        "n_services": len(a.get_services()),
        "n_receivers": len(a.get_receivers()),
        "n_providers": len(a.get_providers()),
        "manifest_receiver_actions": sorted(recv_actions),
        "n_accessibility_services": acc_services,
        "n_device_admin_receivers": admin_receivers,
        "target_sdk": tsdk, "min_sdk": msdk,
        "has_main_activity": int(bool(a.get_main_activity())),
    }


def extract(sha: str) -> dict:
    t0 = time.time()
    data, src = load_apk(sha)
    rec: dict = {"sha256": sha, "source": src, "apk_size_kb": len(data) // 1024}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except zipfile.BadZipFile as e:
        rec["error"] = f"zip: {e}"
        return rec

    static_hosts: set[str] = set()
    entry_hashes: set[str] = set()
    n_dex = n_dex_strings = 0
    api = {k: 0 for k in API_MARKERS}
    dex_info = {"dex_methods": 0, "dex_classes": 0}
    assets = {"n_assets": 0, "assets_kb": 0, "assets_hidden_dex": 0, "assets_hidden_zip": 0,
              "assets_hidden_elf": 0, "assets_high_entropy": 0}
    native = {"n_native_libs": 0, "native_kb": 0}
    abis: set[str] = set()
    for info in infos:
        if info.is_dir():
            continue
        name = info.filename
        try:
            b = zf.read(info)
        except Exception:
            continue
        entry_hashes.add(hashlib.sha256(b).hexdigest())
        if name.endswith(".dex") and b.startswith(DEX_MAGIC):
            n_dex += 1
            strs, di = dex_strings(b)
            n_dex_strings += len(strs)
            for k in dex_info:
                dex_info[k] += di.get(k, 0)
            pool = b"\n".join(strs)
            for k, pats in API_MARKERS.items():
                if any(p in pool for p in pats):
                    api[k] = 1
            static_hosts |= hosts_from_bytes(pool)
            continue
        # assets, resources, native libs, diğer dosyalar: ham bayt string taraması (Latin-1 + UTF-16LE)
        if name.startswith("lib/") and name.endswith(".so"):
            native["n_native_libs"] += 1
            native["native_kb"] += len(b) // 1024
            abis.add(name.split("/")[1])
        if name.startswith("assets/"):
            assets["n_assets"] += 1
            assets["assets_kb"] += len(b) // 1024
            head = b[:4]
            if head == DEX_MAGIC:
                assets["assets_hidden_dex"] += 1
            elif head == ZIP_MAGIC:
                assets["assets_hidden_zip"] += 1
            elif head == ELF_MAGIC:
                assets["assets_hidden_elf"] += 1
            elif len(b) >= 4096 and entropy(b[:65536]) > 7.5:  # şifreli/sıkıştırılmış gömülü yük işareti
                assets["assets_high_entropy"] += 1
        if len(b) <= 50 * 2**20:
            static_hosts |= hosts_from_bytes(b)
            if name.endswith((".arsc", ".xml")) or name.startswith("assets/"):
                static_hosts |= hosts_from_bytes(utf16_to_bytes(b))

    rec.update(dex_info)
    rec.update({"n_dex": n_dex, "n_dex_strings": n_dex_strings, "n_zip_entries": len(infos)})
    rec.update(api)
    rec.update(assets)
    rec.update(native)
    rec["abis"] = sorted(abis)
    rec["native_x86"] = int(bool(abis & {"x86", "x86_64"}))
    rec["native_arm_only"] = int(bool(abis) and not abis & {"x86", "x86_64"})
    rec["static_hosts"] = sorted(static_hosts)
    rec["n_static_hosts"] = len(static_hosts)
    rec["entry_hashes"] = sorted(entry_hashes)

    try:
        from androguard.core.apk import APK
        with _quiet():
            a = APK(data, raw=True)
        rec.update(manifest_info(a))
    except Exception as e:
        rec["manifest_error"] = f"{type(e).__name__}: {e}"[:300]

    try:
        rec["apkid"] = apkid_scan(data)
    except Exception as e:
        rec["apkid"] = {}
        rec["apkid_error"] = f"{type(e).__name__}: {e}"[:300]
    rec["static_s"] = round(time.time() - t0, 2)
    return rec


def _worker(sha: str) -> dict:
    logging.disable(logging.CRITICAL)
    try:
        from loguru import logger
        logger.remove()
    except Exception:
        pass
    try:
        return extract(sha)
    except Exception as e:
        return {"sha256": sha, "error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()[-800:]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--only-runs", action="store_true", help="yalnızca ok/partial koşusu olan APK'lar")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--sha", nargs="*")
    args = ap.parse_args()

    if args.sha:
        todo = args.sha
    elif args.only_runs:
        todo = ok_runs(include_partial=True)
    else:
        todo = sorted(labels())
    done = set()
    if STATIC_OUT.exists():
        for line in STATIC_OUT.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
                if "error" not in r:
                    done.add(r["sha256"])
            except json.JSONDecodeError:
                pass
    todo = [s for s in todo if s not in done]
    if args.limit:
        todo = todo[:args.limit]
    print(f"[i] {len(todo)} APK statik çıkarılacak ({args.workers} süreç)", flush=True)
    with open(STATIC_OUT, "a", encoding="utf-8") as out, ProcessPoolExecutor(args.workers) as ex:
        futs = {ex.submit(_worker, s): s for s in todo}
        for i, f in enumerate(as_completed(futs), 1):
            r = f.result()
            out.write(json.dumps(r, ensure_ascii=False) + "\n")
            out.flush()
            msg = r.get("error") or f"ok {r.get('static_s')} sn, {r.get('n_static_hosts')} host"
            print(f"[{i}/{len(todo)}] {r['sha256'][:12]} {msg}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
