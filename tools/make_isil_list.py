"""Işıl'a düşen APK'lar için aktarım listesi ve APKPure benign kopyası.

  isil_apk_listesi.csv : sha256, rol, aşama, sınıf, kaynak, paket, versionCode, versionName, indirme ipucu
  isil_apkpure/        : (--copy ile) yalnız APKPure BENIGN dosyaları, data/benign_apks düzeninde
                         (<sha>.apk + varsa <sha>.splits/). Malware ASLA kopyalanmaz.
Malware baytları yalnızca bellekte açılır (manifest okumak için), diske yazılmaz.
"""
import argparse
import csv
import io
import shutil
import zipfile
from pathlib import Path

import pandas as pd
import pyzipper

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def manifest_versions(apk_bytes: bytes):
    try:
        from loguru import logger
        logger.remove()
    except Exception:
        pass
    from androguard.core.axml import AXMLPrinter
    with zipfile.ZipFile(io.BytesIO(apk_bytes)) as z:
        ax = AXMLPrinter(z.read("AndroidManifest.xml")).get_xml_obj()
    ns = "{http://schemas.android.com/apk/res/android}"
    return ax.get("package"), ax.get(ns + "versionCode"), ax.get(ns + "versionName")


def apk_bytes(sha: str, cls: str) -> bytes:
    if cls == "malware":
        with pyzipper.AESZipFile(DATA / "malware_zips" / f"{sha}.zip") as zf:
            zf.setpassword(b"infected")
            return zf.read(zf.namelist()[0])
    return (DATA / "benign_apks" / f"{sha}.apk").read_bytes()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--copy", action="store_true")
    args = ap.parse_args()
    q = pd.read_csv(ROOT / "queue_v2_meta.csv")
    q = q[q.host == "isil"]
    fd = pd.read_csv(DATA / "meta" / "fdroid_candidates_v2.csv").drop_duplicates("sha256").set_index("sha256")
    rows, copy_bytes = [], 0
    dst = ROOT / "isil_apkpure"
    for r in q.itertuples():
        b = apk_bytes(r.sha256, r.cls)
        try:
            pkg, vc, vn = manifest_versions(b)
        except Exception:  # bozuk/oynanmış zip: androguard'ın toleranslı APK ayrıştırıcısı
            try:
                from androguard.core.apk import APK
                x = APK(b, raw=True)
                pkg, vc, vn = x.get_package(), x.get_androidversion_code(), x.get_androidversion_name()
            except Exception as e:  # noqa: BLE001
                pkg, vc, vn = "", "", f"okunamadı: {e!r}"[:80]
        hint = ""
        if r.source == "malwarebazaar":
            hint = "MalwareBazaar: get_file sha256_hash"
        elif r.source == "fdroid":
            name = fd.loc[r.sha256, "apkName"] if r.sha256 in fd.index else ""
            hint = f"https://f-droid.org/repo/{name}" if isinstance(name, str) and name else "F-Droid (paket+versionCode)"
        else:
            splits = DATA / "benign_apks" / f"{r.sha256}.splits"
            hint = "isil_apkpure/ (bulut sürücü)" + (f"; {len(list(splits.glob('*.apk')))} split" if splits.is_dir() else "")
            if args.copy:
                dst.mkdir(exist_ok=True)
                shutil.copy2(DATA / "benign_apks" / f"{r.sha256}.apk", dst / f"{r.sha256}.apk")
                copy_bytes += len(b)
                if splits.is_dir():
                    shutil.copytree(splits, dst / splits.name, dirs_exist_ok=True)
                    copy_bytes += sum(p.stat().st_size for p in splits.rglob("*") if p.is_file())
        rows.append(dict(sha256=r.sha256, role=r.role, stage=r.stage, cls=r.cls, source=r.source,
                         family=r.family if isinstance(r.family, str) else "", package=pkg,
                         versionCode=vc, versionName=vn, download=hint))
    pd.DataFrame(rows).to_csv(ROOT / "isil_apk_listesi.csv", index=False, quoting=csv.QUOTE_MINIMAL)
    print(pd.DataFrame(rows).groupby(["cls", "source"]).size().to_dict())
    if args.copy:
        print(f"isil_apkpure: {copy_bytes / 2**20:.1f} MB")


if __name__ == "__main__":
    main()
