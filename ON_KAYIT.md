# ON_KAYIT — v2 tetikleme deneyi ön kaydı

Kayıt: 2026-12-17 ~23:59 (TSİ), v2 koşuları başlamadan önce. Bu dosya `v2` dalında commit edilir; commit
zamanı ön kayıt zamanıdır. Buradan sonraki her değişiklik ayrı commit ve **"sonradan eklendi"** etiketiyle yapılır.

## 1. Soru ve teşhis

v1'de (555 APK; 269 malware, 286 benign) yalnız-D modeli F1 0,664 (trivial taban 0,653) verdi. Teşhis: dinamik
tetikleme yetersizdi (Monkey olaylarının çoğu trackball/nav; erişilebilirlik, SMS, arama tetikleyicisi yok), bellek
taraması ~%90 koşuda 3000 eşleşme tavanına doldu, Frida geç bağlandı.

**Sınanan hipotez (H1):** Düzeltilmiş tetikleme (v2), aynı APK'larda v1 ölçüm kurallarıyla hesaplanan D skorlarını
malware'de benign'e göre daha fazla artırır ve yalnız-D modelinin ayırt ediciliğini yükseltir.
**H0:** Artış yoktur ya da sınıflar arasında fark yoktur. Sonuç hangisi çıkarsa o raporlanır (berat: "sinyal çıkmazsa
negatif sonuç ve nedenleri raporlanır").

## 2. Sabit tutulanlar (sonuç görüldükten sonra değiştirilmez)

- `static/whitelist.json`, kontrol tabanı (`results_ozellik/memory_baseline.json`, `results_ozellik/d3_baseline.csv`),
  D tanımları ve D-only özellik listesi (14 sütun: D1, D1_ratio, D1_net, D1_mem, D1_ip_nodns, D2, D3, D3_growth,
  D3_kb_t170, D4, D4_ratio, D4_urls, D4_ips, D5) v1'deki hâliyle (`main` dalı, commit 82db6a2) kullanılır.
- Model: v1'deki RF (n_estimators=500, class_weight=balanced, medyan impute), StratifiedGroupKFold 5 fold × 5 seed
  (440–444), grup = malware ailesi / benign paket adı.
- Koşu: APK başına 180 sn, her APK öncesi `clean` snapshot, tüm v2 koşularında aynı ayarlar (düzeltilmiş Monkey;
  DroidBot yok). v2 ayarları `dynamic/run_one.py` içindeki `V2_CONFIG` ve her `meta.json`'daki `v2_config` ile kayıtlıdır.
- Pilotta çökme ya da kayda değer süre artışı nedeniyle kapatılan bir değişiklik olursa bu, ana koşudan ÖNCE bu dosyaya
  ek olarak yazılır (bkz. §8) ve tüm v2 koşularında kapalı kalır.

## 3. Evren ve aşama 1 alt kümesi (seçim kuralı)

Evren: v1'de modele giren 555 APK (`results_ozellik/features_all.csv`, `label` dolu, `data/meta/controls.txt`'teki 5
kontrol hariç). Benign kaynağı `data/meta/benign_downloads.csv` `source` alanından (f-droid / apk-pure).
"Tüm D'leri 0" = D1, D2, D3, D4, D5 sütunlarının hepsi 0 (NaN 0 sayılır) → 48 malware.

Seçim `tools/make_queues_v2.py` ile, `random.Random(440)`:

1. **Malware (~100):** Hedef aile kotası t_f = 100 × n_f / 269, en büyük kalan yöntemiyle tamsayıya yuvarlanır
   (toplam 100). 48 tüm-D-sıfır malware'in hepsi alınır (k_f aileye göre). Her aileden ek olarak
   max(0, t_f − k_f) örnek, o ailenin kalan örnekleri arasından rastgele çekilir. Zorunlu 48 bazı ailelerde kotayı
   aşabileceği için toplam 100'den biraz fazla olabilir; gerçek sayı kuyruk çıktısında raporlanır.
2. **Benign (100):** Kaynağa göre orantılı tabakalı (apk-pure 32/286, f-droid 254/286; en büyük kalan), tabaka içinde
   rastgele.
3. **Aşama 2:** Evrenin kalan APK'ları. v1'de başarısız olan APK'lar v2 kuyruğuna girmez (eşli karşılaştırma yapılamaz).

## 4. Makinelere dağıtım ve sıra

- Her aşamada tabakalar: malware → aile; benign → kaynak. Tabaka içi rastgele sıra, sonra sırayla nisa/isil
  dönüşümlü atanır; her tabakanın ilk ataması bir önceki tabakanın son atamasının tersinden başlar (toplamlar dengeli).
- Makine içi sıra: aşama 1 bütünüyle aşama 2'den önce. Aşama içinde sınıflar oranlarına göre serpiştirilir; sınıf içinde
  aileler/kaynaklar rastgele sırayla dönüşümlü (round-robin) gelir. 09:00'da kuyruk kesildiğinde tamamlanan kısım sınıf ve
  aile bakımından dengeli kalır.
- **Köprü (makine etkisi) kümesi:** aşama 1'den seed 440 ile 3 malware + 3 F-Droid benign seçilir ve İKİ makinede de
  koşulur (her makinenin kuyruğunun başında). Birincil analizde her APK'nın atandığı makinedeki koşusu kullanılır; ikinci
  koşu yalnız makine etkisi kontrolüne girer.
- **Kontroller:** 5 kontrol APK'sı yalnız Nisa'da, aşama 1'den önce koşulur; modele ve tabana girmez, yalnız betimsel
  ("v2 tetikleyicileri zararsız uygulamada D'yi ne kadar oynatıyor").
- Işıl'ın makinesinde bulunamayan ya da kurulamayan (indirme/hash uyuşmazlığı) APK'lar Nisa'nın aynı aşama kuyruğunun
  kalan kısmına, sınıf/aile serpiştirmesini koruyacak şekilde araya eklenir. Kayıt: `queue_moves.csv`.

## 5. v2 ölçüm iki şekilde (her APK için)

- **v2(a)** — v2 yöntemi: D2 = Frida dosya olayları ∪ koşu başı/sonu veri dizini farkı (APK'da olmayan yeni
  .dex/.jar/.apk/.so/.odex/.vdex hash'leri); bellek = tüm benzersiz host/URL kümesi (tavan yok).
- **v2(b)** — v1 ölçüm kuralları: bellekte yalnız ilk 3000 eşleşme; D2 yalnız Frida dosya olayları.
- Tetikleme etkisi = v2(b) − v1. Ölçüm etkisi = v2(a) − v2(b).

## 6. Sabah yapılacak eşli analizler (birincil = aşama 1)

Analiz kümesi: aşama 1'de v1 ve v2'de `status == ok` olan APK'lar (eşler). Her sonuç sınıfa göre ayrı verilir.

1. **En az bir D > 0 oranı** (D1–D5 ham sayılar): v1, v2(b), v2(a). Eşli ikili test: kesin McNemar (v1 vs v2(b);
   v2(b) vs v2(a)).
2. **Her D'nin dağılımı:** medyan, IQR, %>0, ortalama; v1 / v2(b) / v2(a).
3. **Ağ alanı görülen APK oranı:** `n_dyn_domains_net > 0` (pcap'ten DNS/SNI/Host, whitelist sonrası); McNemar.
4. **Wilcoxon işaretli sıra (eşli)** her D için v2(b) − v1 ve v2(a) − v2(b), sınıf başına; sıfır farklar atılır
   (`zero_method="wilcox"`), sıfır olmayan n raporlanır. Etki büyüklüğü: eşli rank-biserial r = (W⁺ − W⁻)/(W⁺ + W⁻).
   Çoklu karşılaştırma: her karşılaştırma ailesinde (5 D × 2 sınıf = 10 test) Holm.
   Sınıf farkı: Δ(v2(b) − v1) malware vs benign, Mann-Whitney U + olasılık üstünlüğü.
5. **Yalnız-D modeli ROC-AUC:** aynı aşama 1 eş kümesinde, §2'deki 14 sütun ve RF/CV ile, v1 ve v2(b) için (v2(a)
   ikincil). OOF olasılıkları 5 seed ortalaması; %95 GA: APK düzeyinde tabakalı bootstrap (2000, seed 440). Fark
   AUC(v2(b)) − AUC(v1) için eşli bootstrap GA. Taban: 0,5.
6. **Dışlananlar:** v2'de failed/partial olanlar sınıf ve aileye göre tablo; v1-ok/v2-fail oranı sınıflar arasında
   Fisher kesin testi (hayatta kalan yanlılığı kontrolü).
7. **Tetikleme betimlemesi:** Monkey olay dağılımı, ön planda kalma oranı, yeniden başlatma sayısı, her tetikleyicinin
   uygulanma/başarı oranı, engellenen SMTP/IRC denemeleri, bellek tavanına ulaşma oranı (v2(b) kuralıyla ve v2(a)'da).

**Karar kuralı (önceden):** H1 desteklenmiş sayılır ancak ve ancak (i) malware'de en az bir D>0 oranı v2(b)'de v1'e göre
McNemar ile p<0,05 artar VE (ii) yalnız-D AUC farkının (v2(b) − v1) %95 GA'sı sıfırın üstündedir. Yalnız (i) sağlanırsa
"tetikleme gözlenen davranışı artırdı ama ayırt ediciliği artırmadı" denir. İkisi de sağlanmazsa teşhis desteklenmez.

## 7. Makine etkisi kontrolü

- Köprü kümesi (6 APK × 2 makine): her D için iki makine arasında eşitlik oranı ve fark; koşu süresi, Monkey olay
  dağılımı, tetikleyici başarısı.
- Aşama 1'de Δ(v2(b) − v1) dağılımı host_id'ye göre (sınıf içinde) Mann-Whitney U; any-D>0 oranı host'a göre.
- `env_check.py` çıktıları iki makinede karşılaştırılır; fark varsa raporda yazılır.
- Makine etkisi anlamlıysa (p<0,05) birincil sonuçlar host'a göre ayrı da verilir.

## 8. İkincil / betimsel

- Aşama 2 (09:00'da kesilir, tamamlanmayabilir): yalnız betimsel; birincil kararı değiştirmez.
- Bu dosyada yazmayan her analiz raporda **"sonradan eklendi (keşifsel)"** etiketiyle verilir.

## 9. Değişiklik günlüğü

- 2026-12-18: Veri aktarımı kuralı değişti (proje sahibi onayı): USB/flash kullanılabilir. Işıl'ın kuyruğundaki
  APKPure benign dosyaları (`isil_apkpure/`, 16 APK + split'ler = 152 dosya, 1760 MB) ve F-Droid benign dosyaları
  (`isil_fdroid/`, 128 APK, 1044 MB) flash diskle fiziksel olarak aktarıldı. Kaynak tarafta (Nisa) her dosyanın SHA-256'sı
  doğrulandı; alıcı tarafta `isil_apkpure_manifest.csv` ve `isil_apk_listesi.csv` ile doğrulanır, eksik/uyuşmayan
  dosyalar §4'e göre Nisa'nın kuyruğuna taşınır. Makineler arası APK dağıtımı değişmedi (takas önerisi uygulanmadı).
  Malware flash diske konmadı; her iki makineye yalnız MalwareBazaar'dan SHA-256 ile gelir.
- 2026-12-18 ~00:40 Pilot (6 APK, runs_v2_pilot/, ana analize girmez): 6/6 ok, çökme yok, koşu 208–217 sn (v1 medyan 204).
  Hiçbir değişiklik kapatılmadı. Gözlemler (ayar değiştirilmedi, raporda sınırlılık): başlatıcı aktivitesi olmayan malware'de
  Monkey çalışamıyor, v1'deki dokunma döngüsü kullanılıyor; SMS tetikleyicisi sistem klavyesinin tenor.com trafiğini
  doğuruyor ve tüm APK'larda D1_net'e +1 ekleyebiliyor (whitelist dondurulduğu için eklenmedi); kontrol APK'sı v2(b)'de
  yüksek D1/D4 veriyor (v1 tabanı aynı kontrol koşularından çıkarıldığı için v1'de 0'dı).
- 2026-12-18 ana koşu (sonuç görülmeden yazıldı; ayar değişikliği yok):
  - Kod: Nisa'nın ilk 16 koşusu commit 858bfb0, kalan Nisa koşuları ve Işıl'ın tüm koşuları d391263. İki commit arasındaki tek
    fark `tools/env_check.py` (koşu kodu, agent.js, whitelist aynı). Hiçbir koşuda git_dirty yok.
  - Makine farkı: emülatör 37.1.11.0 (Nisa) / 37.3.10.0 (Işıl); adb 37.0.1 / 36.0.0. AVD, imaj rev 16, frida-server,
    whitelist.json hash'i iki makinede aynı (env_check). Bu fark §7 köprü kümesi ve host testleriyle raporlanır.
  - 09:00 kesimi: Nisa'da aşama 2'den 12, Işıl'da 37 APK hiç koşmadı (aşama 1 iki makinede tamam). Partial/failed olanlar iki
    makinede de bir kez, aynı ayarla yeniden denendi (Nisa 15: 8 ok, 7 partial; Işıl 13: 5 ok'a döndü, son durum 5 partial +
    3 failed). Eski denemeler `runs_v2/_eski/` altında saklı; analiz son denemeyi kullanır.
  - Gece bekçisi (`tools/bekci.py`) hiç yeniden başlatma yapmadı.
  - Işıl'ın pcap'leri makineden çıkarılmadı (indirilmiş yük içerebilir). Yerine `tools/pcap_ozet.py` ile analyze_pcap çıktısı
    (alan adları, SNI/Host, akışlar, sayaçlar; yük yok) JSON olarak taşındı; `analyze_pcap(.json)` bunu okur. 40 Nisa pcap'inde
    pcap ve JSON yolu birebir aynı sonucu verdi. Ölçüm tanımı değişmedi.
  - Birleştirme: Işıl'ın koşuları `runs_v2/` altına kopyalandı; köprü kümesinin Işıl kopyaları `runs_v2_kopru_isil/` altında.
  - Analiz sırası kullanıcı talimatıyla: §7 makine etkisi, §6.1–6.4, §6.5, (§8 gereği keşifsel) Tablo 6.1 v2 ile; sonra
    "sonradan eklendi" etiketli kestirme testi ve RQ1 Holm/0-0 analizi.
  - Sonuç görüldükten sonra eklenen (keşifsel, karar kuralını değiştirmez): tenor.com duyarlılık analizi (SMS tetikleyicisinin
    klavye uygulaması üzerinden ürettiği alan D1'den çıkarılarak any-D>0 ve yalnız-D AUC yeniden hesaplandı;
    `results_v2/duyarlilik_tenor.txt`). Whitelist değiştirilmedi.
  - Sonuç görüldükten sonra eklenen (keşifsel): yalnız-D AUC'nin aşama 2 (n=291) ve aşama 1+2 (n=491) eşli kümelerinde
    v1 ile v2(b) arasında aynı yöntemle karşılaştırılması (`results_v2/eslesik_genis.txt`). Tablo 6.1 (a)–(f) v2 verisiyle,
    kestirme testi ve RQ1 Holm/0-0 analizi (`results_v2/analiz/`). Bir yazım hatası düzeltildi: tablo biçimlendirmede
    `tabulate` yerine yerel fonksiyon kullanıldı; hesaplar değişmedi.
