"""Tanı testi: uygulamanın çökmesine neyin yol açtığını ayırt eder.
1) düz açılış  2) Frida spawn (ajan yok)  3) Frida spawn + ajan. Her biri snapshot sonrası."""
import os, subprocess, time, sys, frida
from pathlib import Path
APK = os.path.expandvars(r"%USERPROFILE%\Downloads\hpl.apps.android.math_2.apk")
PKG = "hpl.apps.android.math"
S = "emulator-5554"
AGENT = Path(__file__).with_name("agent.js").read_text(encoding="utf-8")
def adb(*a, t=120):
    r = subprocess.run(["adb", "-s", S, *a], capture_output=True, text=True, timeout=t, errors="replace")
    return (r.stdout + r.stderr).strip()
def reset():
    print("snapshot:", adb("emu", "avd", "snapshot", "load", "clean"))
    adb("wait-for-device")
    for _ in range(30):
        if adb("shell", "getprop", "sys.boot_completed").startswith("1"): break
        time.sleep(2)
    adb("root"); time.sleep(3); adb("wait-for-device")
    adb("push", APK, "/data/local/tmp/t.apk")
    print("install:", adb("shell", "pm", "install", "-g", "-t", "/data/local/tmp/t.apk"))
    adb("logcat", "-b", "crash", "-c")
def report(name):
    time.sleep(30)
    crash = adb("logcat", "-b", "crash", "-d")
    n = crash.count("Abort message") + crash.count("FATAL EXCEPTION")
    print(f"== {name}: pid={adb('shell','pidof',PKG) or 'YOK'} cokme_sayisi={n}")
    for l in crash.splitlines():
        if "Abort message" in l or "FATAL EXCEPTION" in l or "Exception:" in l:
            print("   ", l[-160:]); break
    sys.stdout.flush()
def frida_dev():
    adb("shell", "/data/local/tmp/frida-server -D")
    time.sleep(4)
    return frida.get_device_manager().get_device(S, timeout=10)
# 1
reset(); adb("shell", "monkey", "-p", PKG, "-c", "android.intent.category.LAUNCHER", "1"); report("1-duz_acilis")
# 2
reset(); d = frida_dev(); pid = d.spawn([PKG]); d.resume(pid); report("2-frida_spawn_ajansiz")
# 3
reset(); d = frida_dev(); pid = d.spawn([PKG]); s = d.attach(pid); sc = s.create_script(AGENT); sc.load(); d.resume(pid); report("3-frida_spawn_ajanli")
print("BITTI")
