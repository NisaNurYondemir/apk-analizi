"""Ortak yardımcılar: yollar, API anahtarları, CSV okuma/yazma."""
import csv
import hashlib
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
MALWARE_DIR = DATA / "malware_zips"      # MalwareBazaar zip'leri (şifreli, AÇILMAZ)
BENIGN_DIR = DATA / "benign_apks"
META = DATA / "meta"

for d in (MALWARE_DIR, BENIGN_DIR, META):
    d.mkdir(parents=True, exist_ok=True)


def env_key(name: str) -> str:
    """API anahtarını ortam değişkeninden okur. Anahtarlar asla koda yazılmaz."""
    val = os.environ.get(name, "").strip()
    if not val:
        sys.exit(f"[!] {name} ortam değişkeni tanımlı değil. Örn: export {name}=...")
    return val


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def append_csv(path: Path, row: dict, fields: list[str]) -> None:
    """Satırı CSV'ye ekler; dosya yoksa başlıkla oluşturur. Betikler yarıda kesilirse kaldığı yerden devam eder."""
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerow(row)
