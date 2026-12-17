# BMT440 — Statik–Çalışma Anı Uyuşmazlığı ile Android Zararlı Yazılımlarında Gizlenmiş Davranış Tespiti

Işıl Cemre Sağlam, Nisa Nur Yondemir — BMT440, Aralık 2026.

Bir APK'nın statik olarak "söylediği" (DEX/manifest/kaynaklardaki host'lar, izinler, kod yükleme API'leri) ile emülatörde
180 sn çalıştırıldığında "yaptığı" (ağ trafiği, bellekteki URL'ler, yüklenen kod, RWX bölgeler) arasındaki uyuşmazlık (D1–D5)
özellik olarak kullanılır; statik ve dinamik özelliklerle birlikte sınıflandırılır.

**Bu repo yalnız kod içerir.** Malware örnekleri, APK'lar, pcap'ler ve koşu çıktıları güvenlik ve lisans nedeniyle paylaşılmaz
(`.gitignore`). API anahtarları yalnızca ortam değişkeninden okunur (`VT_API_KEY`, `MB_API_KEY`).

## Klasörler
| Klasör | İçerik |
|---|---|
| `collect/` | Veri toplama: MalwareBazaar adayları/indirme, APKPure+F-Droid benign indirme (SHA-256 doğrulamalı), VirusTotal etiketleme, kuyruk |
| `dynamic/` | `run_one.py` (emülatör sıfırlama, kurulum, tcpdump, Frida, Monkey, t060/t120/t170 anlık görüntüleri), `agent.js` (Frida: dosya/dlopen kancaları, bellek `://` taraması) |
| `static/` | `static_extract.py` (androguard + APKiD, malware zip'i bellekte okunur), `dyn_features.py` (D1–D5 + ağ), `run_all_analysis.py` (özellik tabloları, ML, ablation, SHAP) |
| `tools/` | Paketleme (yasak dosya denetimli), maliyet tablosu, süre deneyi (60/180/300 sn) seçimi ve özeti |
| `*.bat` | Windows yürütücüleri: `DEVAM.bat`/`DURDUR.bat` (2 emülatör paralel), `PAKETLE.bat`, `SURE_DENEYI.bat` |

## Ortam
Windows 11, Android Emulator 37.1.11.0, AVD Pixel 4 / API 30 / Google APIs x86_64 (4 GB RAM, 4 çekirdek, salt-okunur `clean` snapshot),
Python 3.14, frida 17.28.0, androguard 4.1.4, APKiD 3.2.0, dpkt 1.9.8. Ayrıntı: `static/README.md`.

## Akış
1. `collect/` → aday listeleri, VT etiketleri, `kuyruk_A.txt`/`kuyruk_B.txt`
2. `DEVAM.bat` → `runs/<sha256>/` (meta.json, net.pcap, maps/meminfo/strings_t*, file_events.json)
3. `static/STATIK.bat` → `data/static/<sha256>.json`
4. `static/OZELLIK.bat` / `ANALIZ.bat` → özellik tabloları ve sonuçlar
