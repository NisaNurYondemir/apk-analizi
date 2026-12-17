"""İki makinenin v2 ortamını karşılaştırmak için özet (ON_KAYIT §7).

  python tools\\env_check.py [--serial emulator-5554] [--avd bmt440_base]
Gizli bilgi yazdırmaz (ortam değişkenlerinden yalnız varlık bilgisi).
"""
import argparse
import hashlib
import os
import platform
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or r.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return f"HATA: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default="emulator-5554")
    ap.add_argument("--avd", default="bmt440_base")
    a = ap.parse_args()
    sdk = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
    avd_home = Path(os.environ.get("ANDROID_AVD_HOME") or Path.home() / ".android" / "avd")
    avd = avd_home / f"{a.avd}.avd"
    print("== host")
    print("os:", platform.platform(), "| python:", sys.version.split()[0])
    print("git:", run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]),
          run(["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"]))
    print("emulator:", run([str(sdk / "emulator" / "emulator.exe"), "-version"]).splitlines()[0])
    print("adb:", " ".join(run(["adb", "version"]).splitlines()[:2]))
    print("== avd", avd)
    cfg = avd / "config.ini"
    keys = ("abi.type", "hw.cpu.ncore", "hw.ramSize", "disk.dataPartition.size", "image.sysdir.1",
            "tag.id", "hw.device.name", "hw.lcd.width", "hw.lcd.height", "hw.lcd.density",
            "hw.gpu.mode", "PlayStore.enabled")
    if cfg.exists():
        kv = dict(l.split("=", 1) for l in cfg.read_text(errors="replace").splitlines() if "=" in l)
        for k in keys:
            print(f"  {k}={kv.get(k, '').strip()}")
        sysdir = sdk / kv.get("image.sysdir.1", "").strip()
        sp = sysdir / "source.properties"
        if sp.exists():
            for l in sp.read_text().splitlines():
                if l.startswith(("Pkg.Revision", "SystemImage.TagId", "AndroidVersion.ApiLevel")):
                    print("  image", l)
    else:
        print("  config.ini YOK")
    snaps = avd / "snapshots"
    print("snapshots:", sorted(p.name for p in snaps.iterdir()) if snaps.exists() else "YOK")
    print("== cihaz", a.serial)
    s = ["adb", "-s", a.serial, "shell"]
    print("state:", run(["adb", "-s", a.serial, "get-state"]))
    print("whoami:", run(s + ["whoami"]))
    print("fingerprint:", run(s + ["getprop", "ro.build.fingerprint"]))
    print("frida-server:", run(s + ["/data/local/tmp/frida-server", "--version"]))
    fs = ROOT / "tools" / "frida-server"
    if fs.exists():
        print("frida-server(host) sha256:", hashlib.sha256(fs.read_bytes()).hexdigest()[:16])
    print("tcpdump:", run(s + ["which", "tcpdump"]), "| iptables:", run(s + ["which", "iptables"]))
    print("== python paketleri")
    for p in ("frida", "androguard", "pyzipper", "psutil", "pandas", "numpy", "scikit-learn", "xgboost",
              "scipy", "dpkt", "tldextract", "apkid"):
        try:
            print(f"  {p}=={metadata.version(p)}")
        except metadata.PackageNotFoundError:
            print(f"  {p}: YOK")
    print("== dosyalar")
    print("  agent.js sha256:", hashlib.sha256((ROOT / "dynamic" / "agent.js").read_bytes()).hexdigest()[:16])
    print("  run_one.py sha256:", hashlib.sha256((ROOT / "dynamic" / "run_one.py").read_bytes()).hexdigest()[:16])
    print("  whitelist.json sha256:", hashlib.sha256((ROOT / "static" / "whitelist.json").read_bytes()).hexdigest()[:16])


if __name__ == "__main__":
    main()
