# BMT-440 Analiz Kodu (Işıl) — README

Proje: *Statik–Çalışma Anı Uyuşmazlığı ile Android Zararlı Yazılımlarında Gizlenmiş Davranış Tespiti*
Güncelleme: 17 Aralık 2026

Bu klasör, Nisa'nın ürettiği dinamik analiz verisini sonuca çeviren kodun tamamıdır. Kural: **hiçbir sayı elle girilmez**. Bütün tablo ve grafikler bu koddan üretilir. Final veri geldiğinde aynı komutlar baştan çalıştırılır.

---

## 1. Dosyalar

| Dosya | Görev | Ne yapar | Kim çalıştırır |
|---|---|---|---|
| `load_runs.py` | I1 | `runs\_index.csv` içinden her sha'nın son durumunu okur. Yalnızca "ok" olanları alır. Etiketi, aileyi/grubu ve tüm dosya yollarını tek tabloda toplar. | Işıl |
| `static_extract.py` | I2 | androguard ile her APK için statik özellikleri çıkarır ve `data\static\<sha>.json` dosyasına yazar. | Nisa (STATIK.bat ile) |
| `STATIK.bat` | I2 | `static_extract.py`'ı Nisa'nın `.venv`'iyle çalıştırır ve log yazar. | Nisa (çift tık) |
| `TEST_STATIK.bat` | I2 | Tek bir APK'yı test eder (APK'yı .bat'ın üstüne sürükleyip bırakın). | Işıl |
| `whitelist.json` | I3 | Normal Android davranışının listesi (alanlar, IP'ler, kod yolları, bellek bölgeleri, receiver'lar). Her maddenin gerekçesi dosyada yazılıdır. | — |
| `pcap_utils.py` | I3/I4 | `net.pcap` dosyasını okur. DNS, TLS SNI, HTTP Host ve TCP akışlarını çıkarır. | (içeriden kullanılır) |
| `dyn_features.py` | I3 + I4 | D1–D5 skorlarını ve ağ özelliklerini hesaplar. | Işıl |
| `run_all_analysis.py` | I5 + I6 | Hepsini tek komutla çalıştırır: özellikler, ML, metrikler, eğriler, SHAP, ablation, alt küme ve istatistik. | Işıl |
| `OZELLIK.bat` | I3–I4 | Nisa'nın PC'sinde yalnızca özellik tablolarını üretir ve `ozellik_paketi.zip` dosyasını oluşturur (birkaç MB). | Nisa (çift tık) |
| `ANALIZ.bat` | I5 + I6 | `run_all_analysis.py`'ı çalıştırır. Veri klasörünü .bat'ın üstüne sürükleyip bırakın. | Işıl |
| `requirements.txt` | — | Gerekli Python paketlerinin listesi. | — |

---

## 2. Veri klasörü yapısı

`veri_ara.zip` ya da `veri_final.zip` açıldığında şu yapı oluşmalı. Bu klasöre aşağıda **veri kökü** deniyor.

```
<veri kökü>\
  runs\_index.csv
  runs\<sha256>\meta.json, strings_t060/120/170.json, maps_t*_<pid>.txt,
                file_events.json, broadcasts.txt, net.pcap, ...
  data\meta\vt_labels.csv
  data\meta\malware_candidates.csv
  data\meta\benign_downloads.csv     (varsa)
  data\meta\controls.txt             (kontrol APK sha listesi, her satıra bir sha)
  data\static\<sha256>.json          (STATIK.bat çıktısı)
```

> Malware zip'leri bu pakette **yer almaz**. Işıl'ın PC'sine yalnızca JSON ve koşu çıktıları gelir.

---

## 3. Kurulum (Işıl'ın PC'si, bir kez)

```
python -m pip install -r requirements.txt
```
`ANALIZ.bat` eksik paket görürse bu kurulumu kendisi yapar.

## 4. Çalıştırma

**Her şeyi tek komutla çalıştırmak için:** veri klasörünü (`veri_ara.zip` açıldığında içinde `runs` ve `data` klasörleri olan klasör) `ANALIZ.bat`'ın üstüne sürükleyip bırakın. Komut satırından çalıştırmak isterseniz:
```
python run_all_analysis.py --root "C:\...\veri_ara" --out results
```
- `--quick`: tek seed ile hızlı deneme yapar. Rapor için kullanmayın.
- `--skip-shap`: SHAP adımını atlar.
- Örnek veride (74 APK) tüm akış yaklaşık 40 saniyede bitti. 500 APK ve 5 seed ile birkaç dakikadan birkaç on dakikaya kadar sürebilir.

**Adımları tek tek çalıştırmak için:**
```
python load_runs.py      --root "<veri kökü>"            -> results\runs_table.csv (+ _excluded.csv)
python dyn_features.py   --root "<veri kökü>" --out results
```

**Hızlı yol (büyük veriyi taşımadan):** `OZELLIK.bat`'ı Nisa'nın PC'sinde `D:\bmt440\static\` klasöründe, kod dosyalarının yanında çalıştırın. Özellik tabloları orada hesaplanır ve birkaç MB'lık `D:\bmt440\ozellik_paketi.zip` dosyası oluşur. Bu zip'i açıp ML'i şu komutla çalıştırın:
```
python run_all_analysis.py --from-features <ozellik_paketi klasörü> --out results
```
Bu yolda 2,5 GB'lık veri paketinin taşınmasına gerek kalmaz.

**Veri setinden çıkarılanlar:** 12 Aralık pipeline testinde kullanılan 2 malware (`assuming.muslim.gave`, `vbulletin.cp.nuts`) analiz listesinde yer almadığı ve eski pipeline sürümüyle koşulduğu için otomatik olarak çıkarılır. Elle eklenecek başka bir çıkarma kararı varsa `data\meta\exclude.txt` dosyasına "sha neden" biçiminde yazılır.

**Nisa'nın PC'sinde (statik çıkarım):**
1. `static_extract.py` ve `STATIK.bat` dosyalarını `D:\bmt440\static\` klasörüne koyun.
2. `STATIK.bat`'a çift tıklayın. Log dosyası `D:\bmt440\logs\static_*.log` olarak yazılır, hatalar `data\static\static_errors.csv` dosyasına gider.
3. 22:00 veri dondurmadan önce bir kez daha çalıştırın. Yalnızca eksik olan sha'ları işler.

---

## 5. Kurallar ve tasarım kararları

**Veri seti**
- Her sha için `_index.csv`'deki **son satır** geçerlidir.
- Yalnızca `status=ok` olanlar veri setine girer. Hocanın notu: başarısız dinamik analizler veri setinden çıkarılır.
- **Etiketler:** malware için VT ≥ 5 motor, benign için VT = 0 motor (Zhu et al., USENIX Security 2020). Eşik `04_vt_label.py`'de uygulanmıştır; burada yalnızca `vt_label` sütunu okunur.
- **Grup** (gruplu çapraz doğrulama için):
  - Malware: aile adı (MalwareBazaar `signature` alanı). Bu alan boşsa etiketlerdeki bilinen aile adı kullanılır. O da yoksa paket adı.
  - Benign: paket adı.
  - Aynı ailenin farklı yazımları birleştirilir (TeaBot/Teabot/Anatsa, Hydra/android_hydra vb.).

**Statik çıkarıcı**
- Malware zip'leri **yalnızca bellekte** açılır, APK diske yazılmaz. SHA-256 kontrol edilir, uyuşmazsa APK işlenmez.
- Her APK ayrı bir alt süreçte ve süre sınırıyla (300 sn) işlenir. Bir APK hata verirse ya da takılırsa koşu durmaz.
- Kod hem androguard 3.x hem 4.x ile çalışır. Nisa'nın `.venv`'indeki androguard sürümüne dokunulmaz, böylece `run_one.py` etkilenmez.
- APKiD kullanılmadı: APKiD bir dosya yolu ister ve malware'i diske yazmak yasak. Onun yerine sezgisel işaretler kullanıldı: kısa sınıf adı oranı, assets içinde dex/ELF dosyaları, entropi, bilinen packer stub'ları ve manifest'te olup DEX'te bulunmayan bileşenler.

**D1–D5** (her biri "çalışma anında görülen ama statikte görünmeyen" mantığıyla hesaplanır)

| Skor | Tanım | Dayanak |
|---|---|---|
| D1 | eTLD+1(DNS ∪ SNI ∪ HTTP Host ∪ bellek URL'leri) − whitelist − statik alanlar. `D1_ratio` = gizli / dinamik. | Mozilla Public Suffix List |
| D2 | Yazılabilir dizinden açılan dex/jar/apk/so dosyalarından APK içinde bulunmayanlar (hash varsa hash'le, yoksa dosya adıyla). | DyDroid (DSN 2017) |
| D3 | Dosyaya bağlı olmayan exec ya da rwx bellek bölgeleri, t170 anında. Kontrol tabanı düşülür. `D3_growth` = t170 − t060. | proc(5), Volatility malfind |
| D4 | Bellekteki URL ve IP'lerden statik string havuzunda olmayanlar. | HARVESTER (NDSS 2016) |
| D5 | Kodda kaydedilen receiver action'ları − manifest action'ları − whitelist. | Android Broadcasts dokümantasyonu |

- Statik JSON'u olmayan APK'larda D1, D4 ve D5 **boş (NaN)** bırakılır ve `static_ok=0` yazılır. Uydurma değer konmaz.
- **Kontrol APK'ları önemli.** Frida her süreçte birkaç rwx bölge açıyor ve Android'in kendi stringleri (ccil.org, adobe.com, sun.com gibi) belleğe düşüyor. Kod bunları kontrol koşularından otomatik olarak çıkarıp düşüyor (`d3_baseline.csv`, `memory_baseline.json`). Kontrol sayısı ne kadar fazla olursa ayıklama o kadar iyi olur. Şu an elimizde yalnızca hpl var. Nisa'dan WebView ya da reklam içeren 3–5 zararsız APK istenmeli.
- `d1_domain_prevalence.csv`: D1'de kalan alanların kaç koşuda görüldüğünü gösterir. Whitelist'i gözden geçirmek için kullanılır ve raporda tablo olarak verilebilir. Bu tabloya dayalı otomatik bir eşik **uygulanmaz**.

**Ağ özellikleri (I4).** Hoca bu ikisini ayrıca sordu:
- `connection_established`: en az bir TCP el sıkışması tamamlandı mı (SYN → SYN/ACK).
- `data_sent`: kurulan bağlantılarda cihazdan dışarı giden payload var mı. Bayt sayısı `out_payload_bytes` sütununda.
- `_nonwl` ile biten sütunlar Google/Android altyapı trafiği hariç tutularak hesaplanır.

---

## 6. ML hattı ve ek analizler (I5, I6)

**Özellik setleri**

| Set | İçerik |
|---|---|
| a_static | Yalnız statik özellikler: izinler, manifest receiver action'ları, bileşen/DEX/native/assets sayıları, API işaretleri, obfuscation ölçümleri |
| b_dynamic | Yalnız dinamik ham gözlemler + ağ özellikleri (pcap) |
| c_static+dyn | a+b doğrudan birleştirme (berat) |
| d_D_only | Yalnız D1–D5 ve oran/alt sayıları (berat) |
| e_all | c+d, hepsi (berat) |
| f_static+D | Ek: statik + D1–D5 |

- İkili özellikler en az 2 APK'da görülüyorsa tutulur (`MIN_DF = 2`). Yalnızca tek bir APK'da görülen bir izin genelleme sağlamaz.
- **Tüm setler aynı satırlar üzerinde değerlendirilir.** Statik JSON'u olmayan APK'lar modelden çıkarılır ve kaç tane oldukları `REPORT_NUMBERS.md` içindeki `n_excluded_no_static` satırında yazar. Böylece setler arasındaki karşılaştırma adil olur.

**Değerlendirme**
- `StratifiedGroupKFold`: 5 fold × 5 seed (440–444). Grup = aile / paket.
- **Modeller:** RandomForest (500 ağaç, `class_weight=balanced`) ve XGBoost (300 tur, derinlik 6). Hiperparametre ayarı yapılmadı. Küçük veride ayar yapmak iç içe CV gerektirir ve aşırı uyum riski taşır, bunu raporda belirtin.
- **Metrikler:** Accuracy, Precision, Recall, F1 (ortalama ± std) ve toplam confusion matrix. Ortalama train süresi ve APK başına test süresi de raporlanır.
- **Eğriler:** XGBoost için tur başına log loss (train/val), RF için OOB hata – ağaç sayısı.
- **Temporal split (ek analiz):** Malware'ler VT `first_submission` tarihine göre sıralanır. En eski %70 train'e, en yeni %30 test'e gider. Benign grupları rastgele %70/%30 bölünür (TESSERACT, USENIX Security 2019).

**I6 analizleri**
- **Ablation:** D1…D5 tek tek çıkarılır ve F1 düşüşü ölçülür (`ablation.csv` ve grafiği).
- **Obfuscated/packed alt küme:** Aynı CV tahminleri kullanılarak bu alt kümede `a_static`, `c_static+dyn`, `e_all` ve `f_static+D` setlerinin F1'leri karşılaştırılır. Projenin asıl yenilik iddiasının kanıtı bu tablo.
- **İstatistik:** Malware ve benign D skorları Mann-Whitney U testiyle karşılaştırılır. Ayrıca ortalama ve medyan farkı için bootstrap %95 güven aralığı hesaplanır (10.000 tekrar).
- **SHAP:** `e_all` üzerinde en iyi model için özet grafik çizilir. D skorlarının tüm özellikler arasındaki sırası `shap_D_rank.csv` dosyasında.
- **Grafikler:** Aile dağılımı, D skoru dağılımları, bağlantı kuruldu / veri gönderildi oranları.

**Çıktılar (`results\`)**
- `REPORT_NUMBERS.md`: **rapora girecek bütün sayılar** burada toplanır. Her sayının yanında hangi dosyadan geldiği yazar. Raporda bu dosyadaki sayıları kullanın, elle sayı yazmayın.
- `fig01_...png` ile başlayan dosyalar numaralı grafiklerdir. Raporda her biri için 1–2 cümle yorum yazılmalı.
- `metrics_summary.csv`, `metrics_folds.csv`, `oof_predictions.csv`, `ablation.csv`, `obfuscated_packed_subset.csv`, `d_scores_mannwhitney_bootstrap.csv`, `temporal_split.csv`, `shap_mean_abs.csv`.

> **Kod testi hakkında:** Elimizde henüz benign koşu olmadığı için akışın tamamını yapay etiketlerle denedim (örnek malware'lerin yarısını "benign" olarak işaretledim). Bu denemede çıkan F1 ≈ 0,5 anlamsızdır ve yalnızca kodun uçtan uca çalıştığını gösterir. Gerçek sonuçlar `veri_ara.zip` ile alınacak.

## 7. Örnek veride görülenler (16 Aralık, runs zip'in 1. parçası)

- 74 ok malware ve 20 aile vardı. Yalnızca 3 koşuda pcap bulunuyordu. Zip eksik geldi, tam veri `veri_ara.zip` ile gelecek.
- D4 somut bir örnek yakaladı: bir TeaBot örneğinin C2 adresi `http://185.215.113.31:83/api/botupdate` statik kodda yok ama bellekte açığa çıkıyor.
- Bir örnek 343 dinamik receiver kaydetti (D5). Malware'in sistem olaylarının hepsini dinlemesi bu şekilde görünüyor.

## 8. Bilinen sınırlılıklar / yapılacaklar

- **Bellek taraması tavanı (önemli):** `run_one.py`'de `SCAN_MAX_HITS = 3000` sınırı var. Nisa'nın veri kontrolüne göre benign snapshot'ların %67'si (66/99), malware snapshot'larının %48'i (339/709) bu tavana ulaşıyor. Bu yüzden:
  - Ham hit sayıları (`hits_t*`) **model özelliği olarak kullanılmıyor**. Bu sayı doygun ve sınıfa göre yanlı olurdu: benign tavana daha sık ulaşıyor ve model bunu "benign işareti" olarak öğrenirdi.
  - String **içeriği** (URL, alan adı, IP) kullanılmaya devam ediyor. Ancak tavana ulaşan snapshot'larda tarama erken kesildiği için bellekteki string havuzu eksik kalır. Bu durum D1'in bellek kısmını ve D4'ü düşük gösterebilir. Yani bu skorlar bir **alt sınırdır**.
  - Her koşu için `scan_capped_t060/t120/t170` ve `scan_capped_any` bayrakları tabloya yazılıyor. Sınıf bazında tavana ulaşma oranı `REPORT_NUMBERS.md` dosyasına giriyor. Raporun sınırlılıklar bölümünde bu sayılar verilmeli.
- **Eksik dosyalar:** 1 malware koşusunda `net.pcap` yok, 3 koşuda bazı `strings_t*.json` dosyaları eksik ve 2 maps dosyası boş (0 bayt). Kod bunları hatasız atlıyor:
  - pcap'i olmayan koşuda `pcap_ok=0` yazılır ve ağ özellikleri boş kalır.
  - Eksik strings dosyası **eksik veri** sayılır, sıfır değil. Bir koşunun üç strings dosyasının hiçbiri yoksa (ör. `com.futuristic.msg`: koşu "ok" ama Frida belleğini okuyamadı) `mem_ok=0` yazılır. Bu koşuda D4, D1_mem ve bellek URL sayıları boş (NaN) kalır, D1 yalnızca ağ verisinden hesaplanır. XGBoost boş değerleri kendisi işler. RF için medyanla doldurulur.
  - Boş maps dosyası bölge içermiyor kabul edilir.

- D2'de hash karşılaştırması `run_one.py`'nin hash listesini nereye yazdığına bağlı. Kod `meta.json` içindeki `d2_hashes` alanını ya da `d2_hashes.json` dosyasını arıyor. İkisi de yoksa dosya adıyla karşılaştırıyor (`D2_hash_based=0`).
- Obfuscation ve packing eşikleri (`short_class_ratio ≥ 0.30` vb.) sezgiseldir. Ham ölçümler JSON'da durur, I6 analizinde eşik değiştirilebilir.
- Whitelist'teki receiver action'ları (GPU_PROFILER, PROXY_CHANGE vb.) Chromium/WebView'ın kaydettikleridir. Örnek veride 34 uygulamada aynı küme halinde görüldü.

## monkey_impact.py (17 Ara)
Monkey'in başlatıcıya düşmesinin model hatasına etkisini OOF tahminlerinden ölçer ve yeniden koşmanın F1'e katkısı için iki üst sınır verir.
`python monkey_impact.py --oof results\oof_predictions.csv --ml monkey_launcher.csv --feat results --out results\monkey`

## RQ2 eşli test ve rapor üretimi (17 Ara)
- `paired_tests.csv`: aynı seed/fold'da iki kümenin F1 farkı, Nadeau & Bengio (2003) düzeltmeli t-testi (e−c, d−b, c−a, e−a, f−a).
- `make_report.py`: `rapor\BMT440_Rapor_Sablon.md` şablonundaki `{{...}}` yer tutucularını sonuç dosyalarından doldurur, `BMT440_Rapor.md/.docx` üretir. Final veriyle: `python make_report.py --sablon ..\rapor\BMT440_Rapor_Sablon.md --results results --monkey results\monkey --out ..\rapor\BMT440_Rapor.md`
