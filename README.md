# BMT440 — Statik–Çalışma Anı Uyuşmazlığı ile Android Zararlı Yazılımlarında Gizlenmiş Davranış Tespiti

Işıl Cemre Sağlam, Nisa Nur Yondemir — BMT440, Aralık 2026.

Bir APK'nın statik olarak "söylediği" (DEX/manifest/kaynaklardaki host'lar, izinler, kod yükleme API'leri) ile emülatörde
180 sn çalıştırıldığında "yaptığı" (ağ trafiği, bellekteki URL'ler, yüklenen kod, RWX bölgeler) arasındaki uyuşmazlık (D1–D5)
özellik olarak kullanılır; statik ve dinamik özelliklerle birlikte sınıflandırılır.

Repo kodu, özellik tablolarını (veri seti) ve tüm sonuç tablolarıyla grafikleri içerir (`results/`). Malware örnekleri, APK'lar,
pcap'ler ve ham koşu çıktıları güvenlik ve lisans nedeniyle paylaşılmaz (`.gitignore`). API anahtarları yalnızca ortam değişkeninden
okunur (`VT_API_KEY`, `MB_API_KEY`).

## Sonuç özeti (17 Aralık 2026 veri dondurması)
555 APK (269 zararlı / 29 aile grubu, 286 zararsız), aile/uygulama gruplu 5-kat çapraz doğrulama × 5 tohum, XGBoost.
Ayrıntı ve tüm sayılar: [`results/REPORT_NUMBERS.md`](results/REPORT_NUMBERS.md), [`results/EK_METRIKLER.md`](results/EK_METRIKLER.md),
[`results/elestiri/`](results/elestiri/).

| Özellik kümesi | F1 | ROC-AUC |
|---|---|---|
| Yalnız statik | 0,946 | 0,985 |
| Yalnız dinamik | 0,752 | 0,851 |
| Yalnız uyuşmazlık skorları (D1–D5) | 0,664 | 0,781 |
| Statik + dinamik | 0,947 | 0,986 |
| Hepsi (statik + dinamik + D1–D5) | 0,948 | 0,986 |

- D1–D5 tek başına sınıfları bir ölçüde ayırıyor, ancak statik ve dinamik özelliklere eklendiğinde anlamlı katkı göstermiyor
  (eşli Nadeau–Bengio t-testi, `results/paired_tests.csv`; ablation `results/ablation.csv`).
- Zamansal bölmede (eski örneklerle eğitim, yenilerle test) tüm özelliklerle F1 ≈ 0,82'ye düşüyor (`results/elestiri/EL_ZAMANSAL.md`).
- Sınırlılıklar: bellek taraması 3000 eşleşme tavanında sık doyuyor (raw hit sayısı modelde yok), Monkey zaman zaman ana ekrana düşüyor
  (`results/monkey/`), dinamik süre 180 sn (60/300 sn karşılaştırması `tools/sure_*.py`).

## Klasörler
| Klasör | İçerik |
|---|---|
| `collect/` | Veri toplama: MalwareBazaar adayları/indirme, APKPure+F-Droid benign indirme (SHA-256 doğrulamalı), VirusTotal etiketleme, kuyruk |
| `dynamic/` | `run_one.py` (emülatör sıfırlama, kurulum, tcpdump, Frida, Monkey, t060/t120/t170 anlık görüntüleri), `agent.js` (Frida: dosya/dlopen kancaları, bellek `://` taraması) |
| `static/` | `static_extract.py` (androguard + APKiD, malware zip'i bellekte okunur), `dyn_features.py` (D1–D5 + ağ), `run_all_analysis.py` (özellik tabloları, ML, ablation, SHAP), `ek_metrikler.py`, `ek_elestiri.py` (ek metrikler ve eleştiri testleri), `monkey_impact.py`, `make_report.py`, `akis_diyagrami.py` |
| `results/` | Final özellik tabloları (`features_*.csv`), metrikler, OOF tahminleri, SHAP, ablation, eleştiri testleri, şekiller (`fig*.png`) |
| `tools/` | Paketleme (yasak dosya denetimli), maliyet tablosu, süre deneyi (60/180/300 sn) seçimi ve özeti |
| `*.bat` | Windows yürütücüleri: `DEVAM.bat`/`DURDUR.bat` (2 emülatör paralel), `PAKETLE.bat`, `SURE_DENEYI.bat` |

## Ortam
Windows 11, Android Emulator 37.1.11.0, AVD Pixel 4 / API 30 / Google APIs x86_64 (4 GB RAM, 4 çekirdek, salt-okunur `clean` snapshot),
Python 3.14, frida 17.28.0, androguard 4.1.4, APKiD 3.2.0, dpkt 1.9.8. Ayrıntı: `static/README.md`.

## Akış
1. `collect/` → aday listeleri, VT etiketleri, `kuyruk_A.txt`/`kuyruk_B.txt`
2. `DEVAM.bat` → `runs/<sha256>/` (meta.json, net.pcap, maps/meminfo/strings_t*, file_events.json)
3. `static/STATIK.bat` → `data/static/<sha256>.json`
4. `static/OZELLIK.bat` / `static/ANALIZ.bat` → `results/` (özellik tabloları, metrikler, şekiller)
