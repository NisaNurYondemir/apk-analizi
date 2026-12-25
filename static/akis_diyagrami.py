"""Rapor/sunum için analiz hattı akış diyagramı (Şekil 4.1). Çıktı: PNG + SVG.
Kullanım: python akis_diyagrami.py --out ..\\rapor\\sekiller
"""
import argparse
import os

import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

COLS = [
    ("1. Veri toplama", "#eef3f8", [
        "MalwareBazaar\nAES zip (infected)", "VirusTotal\n≥ 5 motor → malware",
        "F-Droid / APKPure\nson sürüm", "VirusTotal\n0 motor → benign"]),
    ("2. Dinamik analiz\n(run_one.py, emülatör)", "#fdf2e9", [
        "Temiz başlangıç\nsalt-okunur clean\nsnapshot'tan açılış", "Bellekten kurulum\nadb sync + SHA-256",
        "Başlatma zinciri\nlauncher → aktivite →\nBOOT_COMPLETED → servis",
        "Frida attach\nagent.js: dosya, dlopen", "Monkey 180 sn\n(seed = SHA)",
        "t60 / t120 / t170\nmaps · meminfo ·\nbellek string tarama",
        "t175 broadcasts\ntcpdump → net.pcap", "meta.json\nok / partial / failed"]),
    ("3. Statik analiz\n(bellekten)", "#eafaf1", [
        "static_extract.py\nandroguard", "APKiD\n(packer / obfuscator)",
        "data/static/<sha>.json\nizin · string · API"]),
    ("4. Özellik ve model", "#f4ecf7", [
        "dyn_features.py\nD1–D5 + ağ özellikleri", "whitelist.json +\nkontrol APK tabanı",
        "run_all_analysis.py\nRF / XGBoost\ngruplu 5-fold × 5 seed", "SHAP · ablation ·\nistatistik → rapor"]),
]


def box(ax, x, y, w, h, text, fc):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.015,rounding_size=0.06",
                                fc=fc, ec="#34495e", lw=0.8))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=6.6)


def arrow(ax, x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", lw=0.8, color="#34495e"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    nmax = max(len(c[2]) for c in COLS)
    H = nmax * 1.0 + 1.2
    fig, ax = plt.subplots(figsize=(10, H * 0.62), dpi=200)
    ax.set_xlim(0, 10); ax.set_ylim(0, H); ax.axis("off")
    cw, gap, bw, bh = 2.5, 0.0, 2.05, 0.72
    tops = []
    for ci, (title, color, items) in enumerate(COLS):
        x0 = ci * cw
        ax.add_patch(plt.Rectangle((x0 + 0.05, 0.05), cw - 0.1, H - 0.1, fc=color, ec="none", alpha=0.45))
        ax.text(x0 + cw / 2, H - 0.35, title, ha="center", va="center", fontsize=7.8, fontweight="bold")
        step = (H - 1.0) / len(items)
        bx = x0 + (cw - bw) / 2
        ys = []
        for k, t in enumerate(items):
            y = H - 0.85 - (k + 1) * step + (step - bh) / 2
            box(ax, bx, y, bw, bh, t, "white")
            ys.append(y)
            if k:
                arrow(ax, bx + bw / 2, ys[k - 1], bx + bw / 2, y + bh)
        tops.append((bx, ys[0], ys[-1]))
    for ci in range(len(COLS) - 1):
        bx, y_first, y_last = tops[ci]
        nbx, ny_first, _ = tops[ci + 1]
        arrow(ax, bx + bw, y_last + bh / 2, nbx, ny_first + bh / 2)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(a.out, f"fig00_akis_diyagrami.{ext}"))
    print("Yazıldı:", os.path.join(a.out, "fig00_akis_diyagrami.png"))


if __name__ == "__main__":
    main()
