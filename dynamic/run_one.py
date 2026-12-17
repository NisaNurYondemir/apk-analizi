"""Dinamik analiz: bir (veya bir listedeki her) APK için 180 saniyelik otonom analiz.

Her APK için sırasıyla:
  1. Emülatörü `clean` snapshot'ına döndürür (temiz başlangıç)           [hoca md. 7]
  2. APK'yı bilgisayara açık dosya olarak YAZMADAN, bellekten kurar         [hoca md. 8]
  3. tcpdump (ağ) ve frida-server'ı (bellek, kod yükleme) başlatır
  4. Uygulamayı Frida ile başlatır ve Monkey ile 180 sn etkileşir           [hoca md. 6]
  5. Belleği DURATION'ın 1/3'ü, 2/3'ü ve bitimden 10 sn önce ölçer         [hoca md. 3]
     (180 sn için: 60., 120., 170. saniye)
  6. Bitimden 5 sn önce kayıtlı broadcast receiver'ları alır (D5)
  7. Çıktıları runs/<sha256>/ altına yazar; hataları ayrıca kaydeder       [hoca md. 9, 10]

Ham veriyi toplar; D1–D5 hesaplaması bu betikte YAPILMAZ (Işıl'ın hesaplama modülü).

Kullanım (PowerShell, emülatör açık, .venv etkin):
  python dynamic\\run_one.py --apk D:\\test\\uygulama.apk          # tek dosya ile deneme
  python dynamic\\run_one.py --sha <sha256>                       # data\\ altındaki örnek
  python dynamic\\run_one.py --list secim.txt                      # toplu (satır başına bir sha256)
Seçenekler: --serial emulator-5554  --duration 180  --out runs
"""
import argparse
import csv
import hashlib
import json
import os
import subprocess
import queue
import re
import shutil
import socket
import struct
import sys
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path

import frida
import pyzipper

try:
    import psutil
except ImportError:  # kaynak ölçümü isteğe bağlı
    psutil = None

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
AGENT = Path(__file__).with_name("agent.js")
FRIDA_SERVER = "/data/local/tmp/frida-server"
PCAP_DEV = "/data/local/tmp/cap.pcap"
USE_EXEC_IN = False
SPAWN_GATING = False    # --spawn-gating ile açılır
LAUNCH_MODE = "attach"  # attach: normal başlat + sonra bağlan; spawn: Frida ile başlat
SCAN_MAX_MB = 512
SCAN_BUDGET_MS = 35000   # ajan içindeki tarama bu sürede kısmi sonuçla döner
SCAN_TIMEOUT_S = 50
SCAN_MAX_HITS = 3000
SCAN_MAX_TOKENS = 50000   # v2: benzersiz URL belirteci üst sınırı (aşılırsa tokens_capped kaydedilir)
# Uygulamanın kendisinin yazabildiği yerler: buradan yüklenen kod D2 için adaydır
WRITABLE_PREFIXES = ("/data/data/", "/data/user/", "/sdcard/", "/storage/", "/data/local/tmp/")

# ---------------------------------------------------------------- v2 ayarları (ON_KAYIT.md §2)
# Tüm v2 koşularında aynı; her meta.json'a "v2_config" olarak yazılır. Pilotta kapatılan bir
# değişiklik burada False yapılır ve ON_KAYIT.md §9'a yazılır.
V2_CONFIG = {
    "version": "v2",
    "monkey_pct": {"touch": 60, "motion": 20, "appswitch": 10, "pinchzoom": 5, "majornav": 5,
                   "trackball": 0, "nav": 0, "anyevent": 0, "syskeys": 0,
                   "rotation": 0, "flip": 0, "permission": 0},
    "monkey_throttle_ms": 400,
    "foreground_watchdog": True, "foreground_check_s": 5,
    "trigger_accessibility": True, "trigger_notification_listener": True, "trigger_sms_role": True,
    "trigger_sms": True, "trigger_call": True, "trigger_broadcasts": True,
    "datadir_code_hash": True,
    "scan_v2": True, "scan_first_hits": SCAN_MAX_HITS, "scan_budget_ms": SCAN_BUDGET_MS,
    "scan_max_mb": SCAN_MAX_MB,
    "block_ports": [25, 465, 587, 6667],
    # Tetikleyici zamanlaması (uygulama başlangıcından sn); 60/120/170 ölçüm anlarından uzak
    "schedule": {"grant": 5, "sms1": 30, "sms2": 45, "broadcasts": 90, "call": 100, "call_end": 112,
                 "sms3": 140},
}
HOST_ID = None
CODE_EXT = (".dex", ".jar", ".apk", ".so", ".odex", ".vdex")


def git_commit() -> dict:
    try:
        h = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                           text=True, timeout=10).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no",
                                "--", "dynamic", "static"], capture_output=True, text=True,
                               timeout=10).stdout.strip()
        return {"git_commit": h, "git_dirty": bool(dirty)}
    except Exception as e:  # noqa: BLE001
        return {"git_commit": None, "git_error": str(e)}


def notify(text: str) -> None:
    """Hata/bitiş bildirimi (hoca notu). WhatsApp: CALLMEBOT_PHONE + CALLMEBOT_KEY,
    ya da telefona push: NTFY_TOPIC. İkisi de yoksa yalnızca ekrana yazar."""
    print(f"[bildirim] {text}")
    try:
        import os
        import urllib.parse
        import urllib.request
        phone, key = os.environ.get("CALLMEBOT_PHONE"), os.environ.get("CALLMEBOT_KEY")
        topic = os.environ.get("NTFY_TOPIC")
        if phone and key:
            url = ("https://api.callmebot.com/whatsapp.php?phone=" + urllib.parse.quote(phone)
                   + "&text=" + urllib.parse.quote(text) + "&apikey=" + urllib.parse.quote(key))
            urllib.request.urlopen(url, timeout=20).read()
        elif topic:
            req = urllib.request.Request(f"https://ntfy.sh/{topic}", data=text.encode("utf-8"))
            urllib.request.urlopen(req, timeout=20).read()
    except Exception as e:
        print(f"[bildirim gönderilemedi] {e}")


def write_atomic(path: Path, text: str) -> None:
    """Önce geçici dosyaya yazar, sonra yer değiştirir: yarıda kesilirse eksik dosya kalmaz."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def log(msg: str) -> None:
    print(f"    {datetime.now().strftime('%H:%M:%S')}  {msg}", flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Adb:
    def __init__(self, serial: str):
        self.serial = serial

    def run(self, *args, timeout=60, data: bytes | None = None, check=False) -> str:
        r = subprocess.run(["adb", "-s", self.serial, *args], input=data,
                           capture_output=True, timeout=timeout)
        out = r.stdout.decode("utf-8", "replace")
        if check and r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace").strip() or out.strip()
            raise RuntimeError(f"adb {' '.join(args[:3])}: {err}")
        return out

    def sh(self, cmd: str, timeout=60) -> str:
        return self.run("shell", cmd, timeout=timeout)

    def popen(self, cmd: str, stdout=subprocess.DEVNULL) -> subprocess.Popen:
        return subprocess.Popen(["adb", "-s", self.serial, "shell", cmd],
                                stdout=stdout, stderr=subprocess.STDOUT)


class StageError(Exception):
    def __init__(self, stage: str, msg: str):
        super().__init__(msg)
        self.stage = stage


# ---------------------------------------------------------------- hazırlık

def load_apk(sha: str | None, apk_path: str | None) -> tuple[str, bytes, str]:
    """APK baytlarını belleğe alır. Malware zip'ten diske yazılmadan çıkarılır."""
    if apk_path:
        data = Path(apk_path).read_bytes()
        return hashlib.sha256(data).hexdigest(), data, "file"
    z = DATA / "malware_zips" / f"{sha}.zip"
    if z.exists():
        with pyzipper.AESZipFile(z) as zf:
            zf.setpassword(b"infected")
            data = zf.read(zf.namelist()[0])
        source = "malware"
    else:
        b = DATA / "benign_apks" / f"{sha}.apk"
        if not b.exists():
            raise StageError("load", "APK bulunamadı (malware_zips / benign_apks)")
        data, source = b.read_bytes(), "benign"
    if hashlib.sha256(data).hexdigest() != sha:
        raise StageError("load", "SHA-256 uyuşmuyor")
    return sha, data, source


EMULATOR = None  # main() içinde ayarlanır: (avd, gpu)


def responsive(adb: Adb) -> bool:
    """Android'in gerçekten tepki verdiğini kontrol eder (açılış tamam + paket yöneticisi cevap veriyor)."""
    try:
        if adb.sh("getprop sys.boot_completed", timeout=10).strip() != "1":
            return False
        return "package:" in adb.sh("pm path android", timeout=20)
    except subprocess.TimeoutExpired:
        return False


def wait_boot(adb: Adb, limit_s: int) -> None:
    """Emülatör hazır olana kadar bekler; toplam süre limit_s'i geçerse hata verir."""
    deadline = time.time() + limit_s
    while time.time() < deadline:
        try:
            if adb.serial in _adb_devices_out() and responsive(adb):
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(3)
    raise StageError("restore", f"emülatör {limit_s} sn içinde hazır olmadı")


def _adb_devices_out() -> str:
    """`adb devices` çıktısı; adb sunucusu kilitlenmişse sunucuyu yeniden başlatır."""
    try:
        return subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15).stdout
    except subprocess.TimeoutExpired:
        log("adb sunucusu yanıt vermiyor, yeniden başlatılıyor")
        for args in (["adb", "kill-server"], ["adb", "start-server"]):
            try:
                subprocess.run(args, capture_output=True, timeout=30)
            except subprocess.TimeoutExpired:
                pass
        try:
            return subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15).stdout
        except subprocess.TimeoutExpired:
            return ""


def _kill_emulator_proc(port: str) -> None:
    """Bu porta ait askıda kalmış emulator/qemu süreçlerini zorla kapatır (yalnızca bu port)."""
    ps = ("Get-CimInstance Win32_Process | Where-Object { ($_.Name -like 'qemu-system*' -or "
          "$_.Name -eq 'emulator.exe') -and $_.CommandLine -like '*-port " + port + "*' } | "
          "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=60)
    except Exception as e:  # noqa: BLE001
        log(f"emülatör süreci kapatılamadı: {e}")


def restart_from_snapshot(adb: Adb) -> None:
    """Yedek yöntem: emülatörü kapatıp `clean` snapshot'ından yeniden başlatır.
    `emu kill` işe yaramazsa (askıda kalan emülatör) süreci zorla kapatır ve
    kilitlenmiş adb sunucusunu yeniden başlatır."""
    import os
    avd, gpu = EMULATOR
    port = adb.serial.split("-")[-1]
    try:
        adb.run("emu", "kill", timeout=20)
    except subprocess.TimeoutExpired:
        pass
    gone = False
    for _ in range(20):  # cihaz listeden düşene kadar bekle
        if adb.serial not in _adb_devices_out():
            gone = True
            break
        time.sleep(1)
    _kill_emulator_proc(port)  # askıda kalan qemu kalmasın
    if not gone:
        log("emülatör kapanmadı, süreç zorla sonlandırıldı")
    time.sleep(5)
    _adb_devices_out()
    exe = Path(os.environ.get("BMT_EMULATOR") or Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk" / "emulator" / "emulator.exe")
    port = adb.serial.split("-")[-1]
    subprocess.Popen([str(exe), "-avd", avd, "-port", port, "-gpu", gpu, "-no-audio", "-read-only",
                      "-snapshot", "clean", "-no-snapshot-save", "-no-boot-anim"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_boot(adb, 240)


FRIDA_LOCAL = ROOT / "tools" / "frida-server"
RESET_MODE = "cold"  # cold: her APK'da verisi silinmiş temiz açılış; snapshot: canlı snapshot dönüşü


def cold_reset(adb: Adb, meta: dict) -> None:
    """Snapshot kullanmadan temiz başlangıç: emülatörü verileri silinmiş halde (-wipe-data)
    sıfırdan açar, frida-server'ı yükler ve analiz ayarlarını uygular. Yavaştır ama
    snapshot/grafik uyumsuzluklarından etkilenmez."""
    import os
    avd, gpu = EMULATOR
    try:
        adb.run("emu", "kill", timeout=20)
    except subprocess.TimeoutExpired:
        pass
    for _ in range(40):
        if adb.serial not in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout:
            break
        time.sleep(1)
    exe = Path(os.environ.get("BMT_EMULATOR") or Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk" / "emulator" / "emulator.exe")
    port = adb.serial.split("-")[-1]
    subprocess.Popen([str(exe), "-avd", avd, "-port", port, "-gpu", gpu, "-no-audio",
                      "-wipe-data", "-no-snapshot", "-no-boot-anim"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_boot(adb, 420)
    adb.run("root", timeout=30)
    time.sleep(3)
    adb.run("wait-for-device", timeout=60)
    if not FRIDA_LOCAL.exists():
        raise StageError("restore", f"frida-server bulunamadı: {FRIDA_LOCAL}")
    adb.run("push", str(FRIDA_LOCAL), FRIDA_SERVER, timeout=180, check=True)
    adb.sh(f"chmod 755 {FRIDA_SERVER}")
    for cmd in ("svc power stayon true",
                "settings put system screen_off_timeout 2147483647",
                "settings put global window_animation_scale 0",
                "settings put global transition_animation_scale 0",
                "settings put global animator_duration_scale 0",
                "wm dismiss-keyguard"):
        safe_sh(adb, cmd, 20, meta)


def restore_clean(adb: Adb, meta: dict) -> None:
    """Önce çalışan emülatörde snapshot'a döner (hızlı). Emülatör tepki vermezse
    otomatik olarak kapatıp snapshot'tan yeniden başlatır (yavaş ama güvenilir)."""
    if RESET_MODE == "cold":
        cold_reset(adb, meta)
        meta["reset_method"] = "cold_wipe"
        if adb.sh("whoami", timeout=10).strip() != "root":
            raise StageError("restore", "root yetkisi alınamadı")
        adb.sh("date -u " + datetime.now(timezone.utc).strftime("%m%d%H%M%Y.%S"), timeout=10)
        return
    ok = False
    try:
        out = adb.run("emu", "avd", "snapshot", "load", "clean", timeout=60)
        if "OK" in out:
            adb.run("wait-for-device", timeout=60)
            for _ in range(15):
                if responsive(adb):
                    ok = True
                    break
                time.sleep(2)
    except subprocess.TimeoutExpired:
        pass
    if ok:
        meta["reset_method"] = "snapshot_load"
    else:
        log("emülatör tepki vermiyor, snapshot'tan yeniden başlatılıyor")
        restart_from_snapshot(adb)
        meta["reset_method"] = "restart"
    adb.run("root", timeout=30)
    time.sleep(2)
    adb.run("wait-for-device", timeout=60)
    if adb.sh("whoami", timeout=10).strip() != "root":
        raise StageError("restore", "root yetkisi alınamadı")
    # Snapshot eski bir saatte kaldığı için cihaz saatini bilgisayarla eşitle (TLS için)
    adb.sh("date -u " + datetime.now(timezone.utc).strftime("%m%d%H%M%Y.%S"), timeout=10)


def third_party_packages(adb: Adb) -> set[str]:
    return {l.split(":", 1)[1].strip() for l in adb.sh("pm list packages -3").splitlines()
            if l.startswith("package:")}


MANIFEST_INFO: dict = {}


def package_name(data: bytes) -> str | None:
    """Paket adını APK'nın manifest'inden okur (androguard). Okunamazsa None."""
    try:
        try:
            from loguru import logger
            logger.remove()  # androguard'ın ayrıntılı günlüğünü sustur
        except Exception:
            pass
        from androguard.core.apk import APK
        a = APK(data, raw=True)
        MANIFEST_INFO.clear()
        MANIFEST_INFO.update({
            "main_activity": a.get_main_activity(),
            "activities": a.get_activities()[:20],
            "services": a.get_services()[:20],
            "receivers": a.get_receivers()[:20],
        })
        # v2: tetikleyiciler için izinle korunan servisler ve SMS_DELIVER alıcısı
        ns = "{http://schemas.android.com/apk/res/android}"
        acc, nls, sms_deliver = [], [], False
        try:
            xml = a.get_android_manifest_xml()
            for s in xml.iter("service"):
                perm, name = s.get(ns + "permission"), s.get(ns + "name")
                if perm == "android.permission.BIND_ACCESSIBILITY_SERVICE" and name:
                    acc.append(name)
                elif perm == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" and name:
                    nls.append(name)
            for act in xml.iter("action"):
                if act.get(ns + "name") == "android.provider.Telephony.SMS_DELIVER":
                    sms_deliver = True
        except Exception as e:  # noqa: BLE001
            MANIFEST_INFO["v2_manifest_error"] = repr(e)[:200]
        MANIFEST_INFO.update({"accessibility_services": acc, "notification_listeners": nls,
                              "sms_deliver": sms_deliver})
        return a.get_package()
    except Exception:
        return None


def _adb_req(s: socket.socket, payload: bytes) -> None:
    s.sendall(b"%04x" % len(payload) + payload)
    st = s.recv(4)
    if st != b"OKAY":
        raise RuntimeError(f"adb sunucusu: {st!r} {s.recv(256)!r}")


def push_bytes(serial: str, data: bytes, dev_path: str, mode: int = 0o644, timeout: float = 120) -> None:
    """Bellekteki baytları bilgisayarda dosya oluşturmadan cihaza yazar.
    `adb push`un kullandığı sync protokolü (SEND/DATA/DONE) adb sunucusuyla (127.0.0.1:5037)
    doğrudan konuşularak uygulanır; kaynak: AOSP adb SYNC.TXT / file_sync_protocol.h."""
    s = socket.create_connection(("127.0.0.1", 5037), timeout=timeout)
    try:
        _adb_req(s, f"host:transport:{serial}".encode())
        _adb_req(s, b"sync:")
        spec = f"{dev_path},{0o100000 | mode}".encode()
        s.sendall(b"SEND" + struct.pack("<I", len(spec)) + spec)
        for i in range(0, len(data), 64 * 1024):  # sync DATA parçası en fazla 64 KB
            chunk = data[i:i + 64 * 1024]
            s.sendall(b"DATA" + struct.pack("<I", len(chunk)) + chunk)
        s.sendall(b"DONE" + struct.pack("<I", int(time.time())))
        hdr = b""
        while len(hdr) < 8:
            part = s.recv(8 - len(hdr))
            if not part:
                raise RuntimeError("adb sync bağlantısı kapandı")
            hdr += part
        if hdr[:4] != b"OKAY":
            n = struct.unpack("<I", hdr[4:])[0]
            raise RuntimeError(f"adb sync SEND: {hdr[:4]!r} {s.recv(n)!r}")
        s.sendall(b"QUIT" + struct.pack("<I", 0))
    finally:
        s.close()


def install_split_session(adb: Adb, sha: str, split_dir: Path, meta: dict, tried: list) -> str:
    """Base APK + <sha>.splits/*.apk dosyalarını cihaza kopyalar ve tek bir paket yöneticisi
    oturumunda kurar (pm install-create / install-write / install-commit).
    Dosyalar zaten diskte (benign) olduğu için geçici kopya oluşturulmaz.
    Döndürdüğü metin install-commit çıktısıdır; başarısızlıkta boş metin."""
    base = DATA / "benign_apks" / f"{sha}.apk"
    files = [base] + sorted(p for p in split_dir.glob("*.apk") if p.is_file())
    meta["n_splits"] = len(files) - 1
    pushed: list[str] = []
    sid = None
    try:
        for i, p in enumerate(files):
            dev = f"/data/local/tmp/bmt_split_{i}.apk"
            r = subprocess.run(["adb", "-s", adb.serial, "push", str(p), dev],
                               capture_output=True, timeout=120)
            pushed.append(dev)
            if r.returncode != 0:
                tried.append(f"push {p.name}: {(r.stdout + r.stderr).decode('utf-8', 'replace').strip()[-200:]}")
                return ""
        out = adb.sh("pm install-create -g -t", timeout=60).strip()
        m = re.search(r"\[(\d+)\]", out)
        if not m:
            tried.append(f"install-create: {out[-200:] or 'çıktı yok'}")
            return ""
        sid = m.group(1)
        for i, (p, dev) in enumerate(zip(files, pushed)):
            # Oturum içi adlar benzersiz ve kabuk açısından güvenli olsun diye sıra numarasıyla verilir
            name = "base.apk" if i == 0 else f"split_{i}.apk"
            out = adb.sh(f"pm install-write -S {p.stat().st_size} {sid} {name} {dev}", timeout=120).strip()
            if "Success" not in out:
                tried.append(f"install-write {p.name}: {out[-200:] or 'çıktı yok'}")
                return ""
        msg = adb.sh(f"pm install-commit {sid}", timeout=180).strip()
        tried.append(f"pm install-commit ({len(files) - 1} split): {msg[-200:] or 'çıktı yok'}")
        if "Success" in msg:
            sid = None  # oturum tamamlandı, iptal edilmesin
        return msg
    except subprocess.TimeoutExpired as e:
        tried.append(f"zaman aşımı: {' '.join(map(str, e.cmd[3:5]))}")
        return ""
    finally:
        if sid is not None:
            try:
                adb.sh(f"pm install-abandon {sid}", timeout=20)
            except Exception:
                pass
        for dev in pushed:
            try:
                adb.sh(f"rm -f {dev}", timeout=20)
            except Exception:
                pass


def install(adb: Adb, data: bytes, sha: str, meta: dict) -> str:
    """Önce APK'yı bilgisayarda dosya oluşturmadan (exec-in) kurmayı dener.
    Olmazsa baytları bilgisayarda dosya oluşturmadan adb sync ile cihaza gönderip `pm install`
    ile kurar. Benign APK'nın <sha>.splits klasörü varsa split oturumuyla kurar."""
    before = third_party_packages(adb)
    expected = package_name(data)
    meta["package_from_manifest"] = expected
    if expected and expected in before:
        # Temiz durumda bu paket olmamalı; varsa kaldırılıp yeniden kurulur ve kayda geçer
        adb.run("uninstall", expected, timeout=60)
        meta["preinstalled_removed"] = True
        before.discard(expected)
    tried = []
    msg = ""
    if USE_EXEC_IN:  # Windows'taki adb'de takıldığı görüldü; varsayılan kapalı
        try:
            r = subprocess.run(["adb", "-s", adb.serial, "exec-in", "cmd", "package", "install",
                                "-g", "-t", "-S", str(len(data))],
                               input=data, capture_output=True, timeout=60)
            msg = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
        except subprocess.TimeoutExpired:
            msg = "zaman aşımı"
        tried.append(f"exec-in: {msg[-200:] or 'çıktı yok'}")
    split_dir = DATA / "benign_apks" / f"{sha}.splits"
    if "Success" not in msg and split_dir.is_dir():
        # APKPure .xapk: base APK + split'ler tek kurulum oturumunda kurulur
        msg = install_split_session(adb, sha, split_dir, meta, tried)
        meta["install_method"] = "split_session"
    elif "Success" not in msg:
        # APK bilgisayarda diske hiç yazılmaz: baytlar bellekten adb'nin dosya aktarma (sync)
        # protokolüyle doğrudan cihaza gönderilir, cihazda SHA-256 doğrulanır, sonra kurulur.
        # (Eski yöntem work\ altına geçici dosya yazıyordu; Defender bunları siliyordu.)
        dev_tmp = "/data/local/tmp/target.apk"
        try:
            push_bytes(adb.serial, data, dev_tmp)
            got = adb.sh(f"sha256sum {dev_tmp}", timeout=60).split()
            if not got or got[0] != sha:
                tried.append(f"push: cihazdaki SHA-256 uyuşmuyor ({got[0][:12] if got else 'yok'})")
            else:
                msg = adb.sh(f"pm install -g -t {dev_tmp}", timeout=180).strip()
                tried.append(f"pm install: {msg[-200:] or 'çıktı yok'}")
        except subprocess.TimeoutExpired as e:
            tried.append(f"zaman aşımı: {' '.join(map(str, e.cmd[3:5]))}")
            msg = ""
        except (OSError, RuntimeError) as e:  # adb sunucusu bağlantısı / sync hatası
            tried.append(f"push (sync): {e}")
            msg = ""
        finally:
            try:
                adb.sh(f"rm -f {dev_tmp}", timeout=20)
            except Exception:
                pass
        meta["install_method"] = "sync_push"
    else:
        meta["install_method"] = "exec_in"
    if "Success" not in msg:
        raise StageError("install", " | ".join(tried))
    after = third_party_packages(adb)
    if expected and expected in after:
        return expected
    new = after - before
    if len(new) != 1:
        raise StageError("install", f"paket adı belirlenemedi: {sorted(new)} (manifest: {expected})")
    return new.pop()


def start_frida(adb: Adb):
    """frida-server'ı arka plan servisi (-D) olarak başlatır, bağlantı kurulana kadar bekler."""
    adb.sh(f"{FRIDA_SERVER} -D", timeout=20)
    last = ""
    for _ in range(15):
        time.sleep(2)
        if not adb.sh("pidof frida-server", timeout=10).strip():
            last = "frida-server süreci yok"
            continue
        try:
            device = frida.get_device_manager().get_device(adb.serial, timeout=10)
            device.enumerate_processes()
            return device
        except Exception as e:
            last = str(e)
    raise StageError("frida", f"frida-server'a bağlanılamadı: {last}")


def safe_sh(adb: Adb, cmd: str, timeout: int, meta: dict) -> str:
    """Yardımcı ölçümler (top, meminfo) zaman aşımına uğrarsa analizi durdurmaz."""
    try:
        return adb.sh(cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        meta["errors"].append({"stage": "aux", "error": f"zaman aşımı: {cmd}"})
        return ""


def wait_pids(adb: Adb, pkg: str, seconds: int) -> dict:
    for _ in range(seconds):
        time.sleep(1)
        pids = app_pids(adb, pkg)
        if pids:
            return pids
    return {}


def launch_chain(adb: Adb, pkg: str, meta: dict) -> dict:
    """Uygulamayı sırayla dener: başlatıcı simgesi -> manifest'teki ana/ilk aktiviteler ->
    BOOT_COMPLETED yayını -> ilk servis. Gizli simgeli malware'ler de başlatılabilsin diye."""
    tried = []
    safe_sh(adb, f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1", 30, meta)
    tried.append("launcher")
    pids = wait_pids(adb, pkg, 8)
    acts = [MANIFEST_INFO.get("main_activity")] + list(MANIFEST_INFO.get("activities") or [])
    for act in [a for a in dict.fromkeys(acts) if a][:3]:
        if pids:
            break
        safe_sh(adb, f"am start -n {pkg}/{act}", 30, meta)
        tried.append(f"activity:{act}")
        pids = wait_pids(adb, pkg, 6)
    if not pids:
        safe_sh(adb, f"am broadcast -a android.intent.action.BOOT_COMPLETED -p {pkg}", 30, meta)
        tried.append("boot_completed")
        pids = wait_pids(adb, pkg, 8)
    for svc in (MANIFEST_INFO.get("services") or [])[:2]:
        if pids:
            break
        safe_sh(adb, f"am startservice -n {pkg}/{svc}", 30, meta)
        tried.append(f"service:{svc}")
        pids = wait_pids(adb, pkg, 6)
    meta["launch_tried"] = tried
    return pids


def app_pids(adb: Adb, pkg: str) -> dict[int, str]:
    res = {}
    for line in adb.sh("ps -A -o PID,NAME").splitlines()[1:]:
        parts = line.split(None, 1)
        if len(parts) == 2 and (parts[1] == pkg or parts[1].startswith(pkg + ":")):
            res[int(parts[0])] = parts[1]
    return res


# ---------------------------------------------------------------- v2 yardımcıları

def setup_port_block(adb: Adb, meta: dict) -> None:
    """Kontrollü ağ (hoca md. 8): yalnız SMTP/IRC çıkış portları kapatılır (IPv4+IPv6),
    diğer trafik serbest. Her port ayrı kural: engellenen paket sayısı port başına okunur.
    Snapshot dönüşü kuralları sıfırlar; her koşuda yeniden kurulur."""
    res = {}
    for tool in ("iptables", "ip6tables"):
        for port in V2_CONFIG["block_ports"]:
            out = adb.sh(f"{tool} -I OUTPUT -p tcp --dport {port} -j REJECT --reject-with tcp-reset "
                         f"2>&1 && echo OK", timeout=20).strip()
            res[f"{tool}:{port}"] = "ok" if out.endswith("OK") else out[-120:]
    meta["port_block_setup"] = res
    bad = [k for k, v in res.items() if v != "ok"]
    if any(k.startswith("iptables:") for k in bad):
        meta["errors"].append({"stage": "port_block", "error": f"kural kurulamadı: {bad}"})


def read_port_block(adb: Adb, meta: dict) -> None:
    counts = {}
    for tool in ("iptables", "ip6tables"):
        txt = safe_sh(adb, f"{tool} -L OUTPUT -v -n -x", 20, meta)
        for line in txt.splitlines():
            m = re.match(r"\s*(\d+)\s+(\d+)\s+REJECT\s+tcp.*dpt:(\d+)", line)
            if m and int(m.group(3)) in V2_CONFIG["block_ports"]:
                counts[f"{tool}:{m.group(3)}"] = int(m.group(1))
    meta["port_block_packets"] = counts
    meta["port_block_total"] = sum(counts.values())


def datadir_code(adb: Adb, pkg: str, meta: dict, label: str, out: Path) -> None:
    """D2 için Frida'dan bağımsız ölçüm: uygulama veri dizinlerindeki kod dosyalarını listeler ve
    hash'ler (root). Çıktı: datadir_code_<label>.txt satırları 'sha256  boyut  yol'."""
    dirs = f"/data/data/{pkg} /data/user_de/0/{pkg} /sdcard/Android/data/{pkg} /sdcard/Android/obb/{pkg}"
    names = " -o ".join(f"-iname '*{e}'" for e in CODE_EXT)
    cmd = (f"for d in {dirs}; do [ -d $d ] && find $d -type f \\( {names} \\) 2>/dev/null; done | "
           f"while read f; do echo \"$(sha256sum \"$f\" | cut -d' ' -f1)  $(stat -c %s \"$f\")  $f\"; done")
    t = time.time()
    txt = safe_sh(adb, cmd, 120, meta)
    (out / f"datadir_code_{label}.txt").write_text(txt, encoding="utf-8")
    meta.setdefault("datadir_code", {})[label] = {"n_files": len([l for l in txt.splitlines() if l.strip()]),
                                                  "s": round(time.time() - t, 2)}


def _component(pkg: str, name: str) -> str:
    if name.startswith("."):
        name = pkg + name
    elif "." not in name:
        name = f"{pkg}.{name}"
    return f"{pkg}/{name}"


def resumed_package(adb: Adb) -> str | None:
    try:
        txt = adb.sh("dumpsys activity activities | grep -m1 mResumedActivity", timeout=15)
    except subprocess.TimeoutExpired:
        return None
    m = re.search(r"ActivityRecord\{\S+ \S+ ([^/\s]+)/", txt)
    return m.group(1) if m else ""


class V2Driver:
    """Koşu sırasında tetikleyicileri zamanında uygular ve uygulamayı ön planda tutar.
    Her tetikleyicinin sonucu meta['triggers'] içine, ön plan istatistiği meta['foreground']'a yazılır."""

    def __init__(self, adb: Adb, pkg: str, meta: dict, t0: float, has_launcher: bool):
        self.adb, self.pkg, self.meta, self.t0 = adb, pkg, meta, t0
        self.has_launcher = has_launcher
        self.stop = threading.Event()
        self.trig = meta.setdefault("triggers", {})
        self.fg = meta.setdefault("foreground", {"checks": 0, "in_foreground": 0, "relaunches": 0,
                                                 "not_fg_samples": {}})
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def el(self) -> float:
        return round(time.time() - self.t0, 1)

    def rec(self, name: str, **kv) -> None:
        kv["t"] = self.el()
        self.trig[name] = kv

    def sh(self, cmd: str, timeout=30) -> str:
        try:
            return self.adb.sh(cmd, timeout=timeout).strip()
        except subprocess.TimeoutExpired:
            return "zaman aşımı"

    def emu(self, *args) -> str:
        try:
            return self.adb.run("emu", *args, timeout=20).strip()
        except subprocess.TimeoutExpired:
            return "zaman aşımı"

    # --- tetikleyiciler
    def grant(self) -> None:
        mi, pkg = MANIFEST_INFO, self.pkg
        if V2_CONFIG["trigger_accessibility"]:
            comps = [_component(pkg, s) for s in mi.get("accessibility_services") or []]
            if comps:
                self.sh("settings put secure enabled_accessibility_services " + ":".join(comps))
                self.sh("settings put secure accessibility_enabled 1")
                time.sleep(2)
                dump = self.sh("dumpsys accessibility | grep -i -c " + pkg, 20)
                got = self.sh("settings get secure enabled_accessibility_services")
                self.rec("accessibility", applicable=True, components=comps,
                         applied=all(c in got for c in comps),
                         bound=dump.isdigit() and int(dump) > 0)
            else:
                self.rec("accessibility", applicable=False)
        if V2_CONFIG["trigger_notification_listener"]:
            comps = [_component(pkg, s) for s in mi.get("notification_listeners") or []]
            if comps:
                outs = [self.sh(f"cmd notification allow_listener {c}") for c in comps]
                got = self.sh("settings get secure enabled_notification_listeners")
                self.rec("notification_listener", applicable=True, components=comps,
                         applied=all(c in got for c in comps), out=[o[-100:] for o in outs if o])
            else:
                self.rec("notification_listener", applicable=False)
        if V2_CONFIG["trigger_sms_role"]:
            if mi.get("sms_deliver"):
                out = self.sh(f"cmd role add-role-holder android.app.role.SMS {pkg}")
                holders = self.sh("cmd role get-role-holders android.app.role.SMS 2>/dev/null || "
                                  "dumpsys role | grep -A3 android.app.role.SMS")
                self.rec("sms_role", applicable=True, applied=pkg in holders, out=out[-150:])
            else:
                self.rec("sms_role", applicable=False)

    def sms(self, name: str, text: str) -> None:
        out = self.emu("sms", "send", "5551230001", text)
        self.rec(name, applied=out.startswith("OK"), out=out[-80:])

    def broadcasts(self) -> None:
        res = {}
        for act in ("android.intent.action.BOOT_COMPLETED", "android.net.conn.CONNECTIVITY_CHANGE"):
            out = self.sh(f"am broadcast -a {act} -p {self.pkg}")
            res[act.rsplit(".", 1)[-1]] = "Broadcast completed" in out
        self.rec("broadcasts", applied=all(res.values()), detail=res)

    def call(self) -> None:
        out = self.emu("gsm", "call", "5551230002")
        self.rec("call", applied=out.startswith("OK"), out=out[-80:])

    def call_end(self) -> None:
        out = self.emu("gsm", "cancel", "5551230002")
        self.rec("call_end", applied=out.startswith("OK"), out=out[-80:])

    # --- ön plan bekçisi
    def check_foreground(self) -> None:
        top = resumed_package(self.adb)
        if top is None:
            return
        self.fg["checks"] += 1
        if top == self.pkg:
            self.fg["in_foreground"] += 1
            return
        key = top or "?"
        self.fg["not_fg_samples"][key] = self.fg["not_fg_samples"].get(key, 0) + 1
        if not V2_CONFIG["foreground_watchdog"]:
            return
        if self.has_launcher:
            self.sh(f"monkey -p {self.pkg} -c android.intent.category.LAUNCHER 1", 20)
        else:
            act = next((a for a in self.meta.get("launch_tried", []) if a.startswith("activity:")), None)
            if not act:
                return  # başlatılabilir aktivite yok (servis/receiver tabanlı): yeniden başlatma uygulanamaz
            self.sh(f"am start -n {self.pkg}/{act.split(':', 1)[1]}", 20)
        self.fg["relaunches"] += 1

    def loop(self) -> None:
        sch = V2_CONFIG["schedule"]
        plan = []
        if any(V2_CONFIG[k] for k in ("trigger_accessibility", "trigger_notification_listener", "trigger_sms_role")):
            plan.append((sch["grant"], self.grant))
        if V2_CONFIG["trigger_sms"]:
            plan += [(sch["sms1"], lambda: self.sms("sms1", "Your verification code is 482913")),
                     (sch["sms2"], lambda: self.sms("sms2", "Bank: payment of 120.00 approved")),
                     (sch["sms3"], lambda: self.sms("sms3", "Hi, call me back when you can"))]
        if V2_CONFIG["trigger_broadcasts"]:
            plan.append((sch["broadcasts"], self.broadcasts))
        if V2_CONFIG["trigger_call"]:
            plan += [(sch["call"], self.call), (sch["call_end"], self.call_end)]
        plan.sort(key=lambda x: x[0])
        next_fg = V2_CONFIG["foreground_check_s"]
        while not self.stop.is_set():
            el = time.time() - self.t0
            while plan and plan[0][0] <= el:
                _, fn = plan.pop(0)
                try:
                    fn()
                except Exception as e:  # noqa: BLE001
                    self.meta["errors"].append({"stage": "trigger", "error": repr(e)[:200]})
            if el >= next_fg:
                next_fg += V2_CONFIG["foreground_check_s"]
                try:
                    self.check_foreground()
                except Exception as e:  # noqa: BLE001
                    self.meta["errors"].append({"stage": "foreground", "error": repr(e)[:200]})
            self.stop.wait(0.5)
        for at, fn in plan:  # zamanı gelmeden koşu bittiyse kayda geçsin
            self.trig.setdefault(getattr(fn, "__name__", str(at)), {"applied": False, "reason": "koşu bitti"})

    def finish(self) -> None:
        self.stop.set()
        self.thread.join(30)
        f = self.fg
        f["ratio"] = round(f["in_foreground"] / f["checks"], 3) if f["checks"] else None


# ---------------------------------------------------------------- tek APK

def analyze(adb: Adb, sha: str, data: bytes, source: str, duration: int, out_root: Path) -> dict:
    out = out_root / sha
    if out.exists() and any(out.iterdir()):
        # Yarıda kalmış ya da başarısız eski denemenin dosyaları yeni ölçümlere karışmasın
        old = out_root / "_eski" / f"{sha}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        old.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(out), str(old))
    out.mkdir(parents=True, exist_ok=True)
    meta = {"sha256": sha, "source": source, "serial": adb.serial, "duration_s": duration,
            "started": now_iso(), "errors": [], "timings_s": {}, "snapshots": [],
            "status": "running", "host_id": HOST_ID, "v2_config": V2_CONFIG, **git_commit()}
    file_events: list[dict] = []
    procs: list[subprocess.Popen] = []
    session = None
    monkey_log = None
    driver = None
    host = psutil.Process() if psutil else None
    if host:
        host.cpu_percent(None)

    def timed(name, fn, *a, **k):
        t = time.time()
        try:
            return fn(*a, **k)
        finally:
            meta["timings_s"][name] = round(time.time() - t, 2)

    try:
        log("snapshot'a dönülüyor")
        timed("restore", restore_clean, adb, meta)
        timed("port_block", setup_port_block, adb, meta)
        log("APK kuruluyor")
        pkg = timed("install", install, adb, data, sha, meta)
        log(f"kuruldu: {pkg}")
        meta["package"] = pkg
        meta["manifest"] = dict(MANIFEST_INFO)
        if V2_CONFIG["datadir_code_hash"]:
            timed("datadir_start", datadir_code, adb, pkg, meta, "start", out)

        # Ağ yakalama ve Frida sunucusu
        adb.sh(f"rm -f {PCAP_DEV}")
        procs.append(adb.popen(f"tcpdump -i any -U -w {PCAP_DEV}"))
        log("tcpdump ve frida-server başlatılıyor")
        device = timed("frida_start", start_frida, adb)

        def on_message(msg, _data):
            if msg.get("type") == "send":
                file_events.append(msg["payload"])
            elif msg.get("type") == "error":
                meta["errors"].append({"stage": "agent", "error": msg.get("description", "")})

        agent_src = AGENT.read_text(encoding="utf-8")
        script = None
        child_sessions = []

        # Spawn gating: yeni başlayan her süreç duraklatılır. Frida'nın olay iş parçacığında
        # engelleyici çağrı yapmak kilitlenmeye yol açtığı için olaylar kuyruğa alınır ve
        # ayrı bir iş parçacığında işlenir (ajan yüklenir, süreç devam ettirilir).
        spawn_q: "queue.Queue" = queue.Queue()
        stop_spawn = threading.Event()

        def on_spawn(spawn):
            spawn_q.put(spawn)

        def spawn_worker():
            while not stop_spawn.is_set():
                try:
                    sp = spawn_q.get(timeout=0.5)
                except queue.Empty:
                    continue
                try:
                    if sp.identifier and sp.identifier.startswith(pkg):
                        cs = device.attach(sp.pid)
                        cscr = cs.create_script(agent_src)
                        cscr.on("message", on_message)
                        cscr.load()
                        child_sessions.append(cs)
                        meta.setdefault("child_processes", []).append(sp.identifier)
                except Exception as e:
                    meta["errors"].append({"stage": "spawn_gating", "error": str(e)})
                finally:
                    try:
                        device.resume(sp.pid)
                    except Exception:
                        pass

        if SPAWN_GATING:
            try:
                device.on("spawn-added", on_spawn)
                threading.Thread(target=spawn_worker, daemon=True).start()
                device.enable_spawn_gating()
                meta["spawn_gating"] = True
            except Exception as e:
                meta["spawn_gating"] = False
                meta["errors"].append({"stage": "spawn_gating", "error": str(e)})
        else:
            meta["spawn_gating"] = False
        try:
            if LAUNCH_MODE != "spawn":
                raise RuntimeError("attach modu: uygulama normal başlatılıp Frida sonradan bağlanır")
            pid = device.spawn([pkg])
            session = device.attach(pid)
            meta["spawned_pid"] = pid
            script = session.create_script(agent_src)
            script.on("message", on_message)
            script.load()
            device.resume(pid)
            meta["launch"] = "frida_spawn"
        except Exception as e:  # attach modu ya da spawn'a direnen uygulamalar
            if LAUNCH_MODE == "spawn":
                meta["errors"].append({"stage": "spawn", "error": str(e)})
            pids = launch_chain(adb, pkg, meta)
            if pids:
                main_pid = next((p for p, n in pids.items() if n == pkg), min(pids))
                session = device.attach(main_pid)
                script = session.create_script(agent_src)
                script.on("message", on_message)
                script.load()
                meta["launch"] = "launch_then_attach"
            else:
                meta["launch"] = "no_process"

        exports = getattr(script, "exports_sync", None) or script.exports if script else None
        state = {"detached": False, "pid": None}

        def watch(sess, pid):
            state["detached"] = False
            state["pid"] = pid

            def on_detached(reason, crash):
                state["detached"] = True
                meta["errors"].append({"stage": "detached", "error": str(reason), "pid": pid,
                                       "t": now_iso()})
            sess.on("detached", on_detached)

        if session:
            watch(session, meta.get("spawned_pid") or min(app_pids(adb, pkg) or {0: ""}))

        def ensure_attached(pids):
            """Uygulama yeniden başlatıldıysa (ör. çöküp Monkey tarafından açıldıysa)
            yeni ana sürece bağlanır ve ajanı yeniden yükler."""
            nonlocal session, script, exports
            main = [p for p, n in pids.items() if n == pkg] or sorted(pids)
            if not main:
                return
            if not state["detached"] and state["pid"] in pids:
                return
            try:
                session = device.attach(main[0])
                script = session.create_script(agent_src)
                script.on("message", on_message)
                script.load()
                exports = getattr(script, "exports_sync", None) or script.exports
                watch(session, main[0])
                meta["reattached"] = meta.get("reattached", 0) + 1
                log(f"uygulama süreci değişmiş, yeni sürece bağlanıldı (pid {main[0]})")
            except Exception as e:
                meta["errors"].append({"stage": "reattach", "error": str(e)})
        t0 = time.time()
        meta["app_start"] = now_iso()
        log(f"uygulama başladı ({meta['launch']}), {duration} sn çalışacak")

        # Monkey: sabit tohumla (tekrarlanabilirlik) UI etkileşimi
        seed = int(sha[:8], 16)
        monkey_log = open(out / "monkey.log", "wb")  # finally içinde kapatılır
        procs.append(adb.popen(
            f"monkey -p {pkg} -s {seed} --throttle {V2_CONFIG['monkey_throttle_ms']} "
            + " ".join(f"--pct-{k} {v}" for k, v in V2_CONFIG["monkey_pct"].items()) + " "
            f"--ignore-crashes --ignore-timeouts --ignore-security-exceptions -v 100000",
            stdout=monkey_log))

        # Başlatıcı simgesi olmayan uygulamalarda Monkey "No activities found" deyip kapanır.
        # O durumda ekrandaki aktiviteye rastgele dokunan ve ara sıra Geri tuşuna basan
        # basit bir etkileşim döngüsü başlatılır (aynı tohumdan türetilmiş, tekrarlanabilir).
        time.sleep(3)
        try:
            monkey_log.flush()
            mtxt = (out / "monkey.log").read_text(encoding="utf-8", errors="replace")
        except OSError:
            mtxt = ""
        if "No activities found" in mtxt:
            meta["ui_driver"] = "tap_loop"
            procs.append(adb.popen(
                f"RANDOM={seed % 32768}; i=0; while true; do "
                f"input tap $((RANDOM % 1080)) $((RANDOM % 2200)); "
                f"i=$((i+1)); if [ $((i % 15)) -eq 0 ]; then input keyevent 4; fi; "
                f"sleep 0.4; done"))
        else:
            meta["ui_driver"] = "monkey"
        driver = V2Driver(adb, pkg, meta, t0, has_launcher=meta["ui_driver"] == "monkey")
        driver.thread.start()

        def wait_until(sec):
            left = t0 + sec - time.time()
            if left > 0:
                time.sleep(left)

        snap_at = [round(duration / 3), round(2 * duration / 3), duration - 10]
        for at in snap_at:
            wait_until(at)
            label = f"t{at:03d}"
            log(f"{label}: bellek ölçümü")
            snap = {"label": label, "planned_s": at, "actual_s": round(time.time() - t0, 1)}
            ts = time.time()
            pids = app_pids(adb, pkg)
            snap["pids"] = pids
            th_a = threading.Thread(target=ensure_attached, args=(pids,), daemon=True)
            th_a.start()
            th_a.join(20)
            if th_a.is_alive():
                meta["errors"].append({"stage": "reattach", "error": "yeniden bağlanma 20 sn'de bitmedi"})
                log(f"{label}: Frida yeniden bağlanamadı, bu ölçümde tarama atlanacak")
                exports = None
            for p in pids:
                (out / f"maps_{label}_{p}.txt").write_text(
                    safe_sh(adb, f"cat /proc/{p}/maps", 60, meta), encoding="utf-8")
            (out / f"meminfo_{label}.txt").write_text(
                safe_sh(adb, f"dumpsys meminfo {pkg}", 60, meta), encoding="utf-8")
            (out / f"top_{label}.txt").write_text(
                safe_sh(adb, "top -b -n 1 -m 15", 30, meta), encoding="utf-8")
            snap["maps_meminfo_s"] = round(time.time() - ts, 2)
            if exports and pids:
                ts = time.time()
                box = {}

                def worker():
                    try:
                        box["res"] = exports.scan2(SCAN_BUDGET_MS, SCAN_MAX_MB, SCAN_MAX_HITS, SCAN_MAX_TOKENS)
                    except Exception as e:
                        box["err"] = str(e)

                th = threading.Thread(target=worker, daemon=True)
                th.start()
                th.join(SCAN_TIMEOUT_S)
                if th.is_alive():
                    snap["scan_error"] = f"tarama {SCAN_TIMEOUT_S} sn'de bitmedi"
                elif "err" in box:
                    snap["scan_error"] = box["err"]
                else:
                    res = box["res"]
                    # v2(b): v1 kuralı (ilk 3000 eşleşme) v1 ile aynı dosya biçiminde
                    v1like = {"snippets": res["snippets"], "source": res.get("source"),
                              "hits": min(res["hits"], SCAN_MAX_HITS),
                              "truncated": bool(res["first_cap_reached"] or res["truncated"]),
                              "bytes_scanned": res["bytes_at_first_cap"] if res["first_cap_reached"]
                              else res["bytes_scanned"], "rule": "v1_first_hits"}
                    (out / f"strings_{label}.json").write_text(
                        json.dumps(v1like, ensure_ascii=False), encoding="utf-8")
                    # v2(a): tüm eşleşmelerden benzersiz URL belirteçleri
                    (out / f"strings_all_{label}.json").write_text(json.dumps(
                        {k: v for k, v in res.items() if k != "snippets"}, ensure_ascii=False),
                        encoding="utf-8")
                    snap.update({k: res.get(k) for k in ("hits", "bytes_scanned", "ms", "errors",
                                                         "truncated", "ranges_visited", "ranges_total",
                                                         "first_cap_reached", "tokens_capped")})
                    snap["n_tokens"] = len(res.get("tokens") or [])
                log(f"{label}: tarama {round(time.time() - ts, 1)} sn, "
                    f"{snap.get('scan_error') or str(snap.get('hits')) + ' eşleşme, ' + str(round((snap.get('bytes_scanned') or 0) / 2**20)) + ' MB'}")
                snap["scan_s"] = round(time.time() - ts, 2)
            else:
                snap["scan_error"] = "süreç yok veya Frida bağlı değil"
            meta["snapshots"].append(snap)

        wait_until(duration - 5)
        (out / "broadcasts.txt").write_text(
            safe_sh(adb, "dumpsys activity broadcasts", 90, meta), encoding="utf-8")
        wait_until(duration)
        meta["app_end"] = now_iso()
        meta["observed_s"] = round(time.time() - t0, 1)

        log("süre doldu, veriler toplanıyor")
        if driver:
            driver.finish()
        stop_spawn.set()
        safe_sh(adb, "pkill -f com.android.commands.monkey", 30, meta)
        safe_sh(adb, "pkill -f 'input tap'; pkill -f 'while true'", 30, meta)
        safe_sh(adb, "pkill -INT tcpdump", 30, meta)
        time.sleep(2)
        (out / "crash.log").write_text(safe_sh(adb, "logcat -b crash -d", 30, meta), encoding="utf-8")
        read_port_block(adb, meta)
        if V2_CONFIG["datadir_code_hash"]:
            timed("datadir_end", datadir_code, adb, pkg, meta, "end", out)
        log("ağ kaydı alınıyor")
        try:
            adb.run("pull", PCAP_DEV, str(out / "net.pcap"), timeout=180)
        except subprocess.TimeoutExpired:
            meta["errors"].append({"stage": "pcap", "error": "pcap alınamadı (zaman aşımı)"})

        # D2 adayları: uygulamanın yazabildiği yerlerden açılan KOD dosyaları (tekil yollar).
        # Toplu tek komutla özetlenir; çok sayıda dosyada analiz uzamasın diye en fazla 100 yol.
        code_ext = (".dex", ".jar", ".apk", ".odex", ".vdex", ".oat", ".so")
        cand = sorted({ev["path"] for ev in file_events
                       if ev.get("ok") and ev.get("path", "").startswith(WRITABLE_PREFIXES)
                       and ev["path"].lower().endswith(code_ext)})[:100]
        log(f"{len(file_events)} dosya olayı, {len(cand)} kod dosyası özetlenecek")
        hashes, sizes = {}, {}
        for i in range(0, len(cand), 25):
            part = " ".join(f"'{c}'" for c in cand[i:i + 25])
            for line in safe_sh(adb, f"sha256sum {part} 2>/dev/null", 60, meta).splitlines():
                bits = line.split(None, 1)
                if len(bits) == 2:
                    hashes[bits[1].strip()] = bits[0]
            for line in safe_sh(adb, f"stat -c '%s %n' {part} 2>/dev/null", 60, meta).splitlines():
                bits = line.split(None, 1)
                if len(bits) == 2 and bits[0].isdigit():
                    sizes[bits[1].strip()] = int(bits[0])
        for ev in file_events:
            if ev.get("path") in hashes:
                ev["sha256"] = hashes[ev["path"]]
                ev["size"] = sizes.get(ev["path"])
        (out / "file_events.json").write_text(
            json.dumps(file_events, ensure_ascii=False, indent=1), encoding="utf-8")

        log("bitti")
        missing = [s["label"] for s in meta["snapshots"] if not s["pids"]]
        meta["status"] = "partial" if missing else "ok"
        if missing:
            meta["errors"].append({"stage": "process", "error": f"süreç yok: {missing}"})
    except StageError as e:
        meta["status"] = "failed"
        meta["failed_stage"] = e.stage
        meta["errors"].append({"stage": e.stage, "error": str(e)})
    except Exception as e:
        meta["status"] = "failed"
        meta["failed_stage"] = "unexpected"
        meta["errors"].append({"stage": "unexpected", "error": repr(e),
                               "trace": traceback.format_exc()[-1500:]})
    finally:
        if driver and not driver.stop.is_set():
            driver.finish()

        def frida_cleanup():
            try:
                dev = frida.get_device_manager().get_device(adb.serial, timeout=5)
                dev.disable_spawn_gating()
                for sp in dev.enumerate_pending_spawn():
                    dev.resume(sp.pid)
            except Exception:
                pass
            try:
                if session:
                    session.detach()
            except Exception:
                pass
        th = threading.Thread(target=frida_cleanup, daemon=True)
        th.start()
        th.join(10)  # Frida kapanışta takılırsa analizi bekletmesin
        if th.is_alive():
            meta["errors"].append({"stage": "cleanup", "error": "Frida kapanışı 10 sn'de bitmedi"})
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        if monkey_log:
            monkey_log.close()
        if host:
            meta["host_cpu_percent"] = host.cpu_percent(None)
            meta["host_rss_mb"] = round(host.memory_info().rss / 2**20, 1)
        meta["finished"] = now_iso()
        write_atomic(out / "meta.json", json.dumps(meta, ensure_ascii=False, indent=1))
    return meta


def log_rows(out_root: Path, meta: dict) -> None:
    idx = out_root / "_index.csv"
    new = not idx.exists()
    with open(idx, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["sha256", "source", "package", "status", "observed_s", "serial", "finished"])
        w.writerow([meta["sha256"], meta.get("source"), meta.get("package"), meta["status"],
                    meta.get("observed_s"), meta.get("serial"), meta.get("finished")])
    if meta["status"] != "ok":
        fail = out_root / "_failures.csv"
        new = not fail.exists()
        with open(fail, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new:
                w.writerow(["sha256", "status", "stage", "error", "finished"])
            for e in meta["errors"] or [{"stage": "?", "error": "?"}]:
                w.writerow([meta["sha256"], meta["status"], e.get("stage"),
                            str(e.get("error"))[:300], meta.get("finished")])


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--apk")
    g.add_argument("--sha")
    g.add_argument("--list")
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--duration", type=int, default=180)
    ap.add_argument("--out", default=str(ROOT / "runs_v2"))
    ap.add_argument("--host-id", required=True, choices=["nisa", "isil"])
    ap.add_argument("--spawn-gating", action="store_true")
    ap.add_argument("--launch", choices=["attach", "spawn"], default="attach")
    ap.add_argument("--avd", default="bmt440_base")
    ap.add_argument("--gpu", default="host")
    ap.add_argument("--reset", choices=["cold", "snapshot"], default="snapshot")
    ap.add_argument("--until", help="HH:MM; bu saatten sonra yeni APK başlatma")
    ap.add_argument("--follow", action="store_true",
                    help="--list ile: listeyi sürekli yeniden oku, yeni eklenenleri de çalıştır")
    args = ap.parse_args()
    global EMULATOR, RESET_MODE
    RESET_MODE = args.reset
    EMULATOR = (args.avd, args.gpu)
    global SPAWN_GATING, LAUNCH_MODE
    SPAWN_GATING = args.spawn_gating
    LAUNCH_MODE = args.launch

    global HOST_ID
    HOST_ID = args.host_id
    out_root = Path(args.out)
    if out_root.resolve() == (ROOT / "runs").resolve():
        raise SystemExit("v2 kodu runs/ (v1 verisi) altına yazamaz; --out runs_v2 kullanın")
    out_root.mkdir(parents=True, exist_ok=True)
    adb = Adb(args.serial)

    if args.list:
        targets = [l.strip() for l in open(args.list, encoding="utf-8") if l.strip()]
    else:
        targets = [args.sha]

    consecutive_fail = 0
    counts = {"ok": 0, "partial": 0, "failed": 0}
    stop_flag = ROOT / "DURDUR"
    until = None
    if args.until:
        h, m = map(int, args.until.split(":"))
        until = datetime.now().replace(hour=h, minute=m, second=0, microsecond=0)
        if until <= datetime.now():
            until += timedelta(days=1)  # saat bugün geçtiyse yarınki saat
    stopped = False

    def stop_reason(done: int, total) -> str | None:
        if stop_flag.exists():
            return (f"DURDUR dosyası görüldü: yeni APK başlatılmıyor ({done}/{total} noktasında). "
                    "DEVAM.bat ile kaldığı yerden sürer.")
        if until and datetime.now() >= until:
            return f"Saat {args.until} geçti: yeni APK başlatılmıyor. DEVAM.bat ile kaldığı yerden sürer."
        return None

    def run_target(i: int, total, sha: str) -> None:
        nonlocal consecutive_fail
        if sha and (out_root / sha / "meta.json").exists():
            prev = json.loads((out_root / sha / "meta.json").read_text(encoding="utf-8"))
            if prev.get("status") == "ok":
                print(f"[{i}/{total}] {sha[:12]} zaten tamam, atlandı")
                return
        try:
            sha_, data, source = load_apk(sha, args.apk)
        except StageError as e:
            meta = {"sha256": sha, "status": "failed", "errors": [{"stage": e.stage, "error": str(e)}],
                    "finished": now_iso()}
            log_rows(out_root, meta)
            print(f"[{i}/{total}] {sha[:12]} YÜKLENEMEDİ: {e}")
            return
        print(f"[{i}/{total}] {sha_[:12]} ({source}) analiz ediliyor, ~{args.duration + 60} sn")
        meta = analyze(adb, sha_, data, source, args.duration, out_root)
        log_rows(out_root, meta)
        counts[meta["status"]] = counts.get(meta["status"], 0) + 1
        consecutive_fail = consecutive_fail + 1 if meta["status"] == "failed" else 0
        if consecutive_fail == 3:
            notify(f"[{args.serial}] Art arda 3 analiz başarısız. Son hata: "
                   f"{meta.get('failed_stage')} - {str(meta['errors'][-1].get('error'))[:150]}")
        extra = f" [{meta.get('failed_stage')}]" if meta["status"] == "failed" else ""
        print(f"    -> {meta['status']}{extra}  paket={meta.get('package')}  "
              f"süre={meta.get('observed_s')} sn  dosya olayı={len(json.loads((out_root / sha_ / 'file_events.json').read_text(encoding='utf-8'))) if (out_root / sha_ / 'file_events.json').exists() else 0}")

    if args.list and args.follow:
        # Takip modu: liste dosyası her APK'dan önce yeniden okunur; sonradan eklenen benign'ler de koşar.
        # Sıra: hiç denenmemiş benign -> hiç çalışmamış diğerleri -> failed/partial yeniden deneme.
        # Bir sha bu oturumda en fazla bir kez denenir (sonsuz yeniden deneme olmasın).
        # Liste tükenince bekler; ROOT/V2_BITTI varsa ve yapılacak kalmadıysa biter.
        attempted: set[str] = set()
        done_flag = ROOT / "V2_BITTI"
        n = 0
        last_wait_msg = 0.0
        while True:
            msg = stop_reason(n, "takip")
            if msg:
                print(msg)
                stopped = True
                break
            lst = list(dict.fromkeys(l.strip() for l in open(args.list, encoding="utf-8") if l.strip()))

            def state(s: str) -> str:
                m = out_root / s / "meta.json"
                if not m.exists():
                    return "never"
                try:
                    return json.loads(m.read_text(encoding="utf-8")).get("status") or "never"
                except (OSError, ValueError):
                    return "never"

            pending = [(s, state(s)) for s in lst if s not in attempted]
            pending = [(s, st) for s, st in pending if st != "ok"]
            if not pending:
                if done_flag.exists():
                    break
                if time.time() - last_wait_msg > 600:
                    print(f"{datetime.now():%H:%M} kuyrukta yeni APK yok, bekleniyor "
                          f"(bitirmek için V2_BITTI dosyası)", flush=True)
                    last_wait_msg = time.time()
                time.sleep(60)
                continue

            def prio(item):
                # v2: kuyruk sırası korunur (seed 440 ile dengeli sıralandı); önce hiç denenmemişler
                return 0 if item[1] == "never" else 1

            sha = min(pending, key=prio)[0]  # min kararlı: aynı öncelikte liste sırası korunur
            attempted.add(sha)
            # İki emülatör aynı kuyruğu paylaşır: APK'yı önce sahiplen (atomik dosya oluşturma).
            # Başka bir seri numarasının sahiplendiği APK atlanır; kendi sahiplendiği (yeniden başlatma) sürer.
            claims = out_root / "_claims"
            claims.mkdir(parents=True, exist_ok=True)
            cf = claims / sha
            try:
                fd = os.open(str(cf), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, args.serial.encode())
                os.close(fd)
            except FileExistsError:
                if cf.read_text(errors="replace").strip() != args.serial:
                    continue
            n += 1
            run_target(n, f"takip, {len(pending)} bekliyor", sha)
    else:
        for i, sha in enumerate(targets, 1):
            msg = stop_reason(i - 1, len(targets))
            if msg:
                print(msg)
                stopped = True
                break
            run_target(i, len(targets), sha)
    if args.list:
        if stopped:
            notify(f"[{args.serial}] Analiz durduruldu (DURDUR). Bu oturumda: {counts}")
        else:
            notify(f"[{args.serial}] Liste bitti: {counts}")


if __name__ == "__main__":
    import os
    try:
        main()
        sys.stdout.flush()
        os._exit(0)  # Frida'nın arka plan iş parçacıkları programın kapanmasını bekletmesin
    except KeyboardInterrupt:
        print("Durduruldu. Tekrar çalıştırınca kaldığı yerden devam eder.")
    except Exception as e:
        notify(f"run_one.py çöktü: {e!r}"[:300])
        raise
