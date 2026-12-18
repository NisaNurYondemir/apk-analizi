# v2: Tetikleme deneyi

## Özet tablo

| # | Analiz | Küme | Sonuç | Durum |
|---|---|---|---|---|
| 1 | Makine etkisi (Δ host'a göre, köprü kümesi) | Aşama 1, n = 200 | 12 testin hiçbirinde p<0,05 yok; köprüde D2, D3, D5 büyük ölçüde eşit | Önceden kayıtlı |
| 2a | Malware en az bir D>0, v1 → v2(b) | Aşama 1 | %56,9 → %90,2; McNemar p = 1·10⁻⁹ | Önceden kayıtlı |
| 2b | Benign en az bir D>0, v1 → v2(b) | Aşama 1 | %64,3 → %77,6; p = 0,002 | Önceden kayıtlı |
| 2c | Ağ alanı görülen, malware / benign | Aşama 1 | %22,5 → %59,8 / %18,4 → %34,7 | Önceden kayıtlı |
| 2d | Wilcoxon, tetikleme etkisi (Holm) | Aşama 1 | Anlamlı: malware D1 (r = +0,78), D4 (+0,59); benign D1 (+0,49). D2, D3: yok | Önceden kayıtlı |
| 2e | Wilcoxon, ölçüm etkisi v2(a) − v2(b) | Aşama 1 | D1 ve D4 iki sınıfta artıyor (r = +0,58 … +0,97) | Önceden kayıtlı |
| 3 | Yalnız-D AUC v1 / v2(b) / v2(a) | Aşama 1 | 0,725 / **0,827** / 0,807; fark v2(b) − v1 = +0,102 [+0,015; +0,189] | Önceden kayıtlı |
| — | **Karar kuralı** | Aşama 1 | (i) ve (ii) sağlandı → **H1 desteklendi** | Önceden kayıtlı |
| 4 | Tablo 6.1 (a)–(f), v2 verisi | Aşama 1+2, n = 496 | Değişmedi: statik F1 ≈ 0,92–0,94; yalnız-D AUC 0,79 (v1: 0,80) | Sonradan eklendi |
| 4b | Yalnız-D AUC, eşli | Aşama 1+2, n = 491 | 0,780 → 0,799; fark +0,019 [−0,030; +0,068] | Sonradan eklendi |
| 4c | Yalnız-D AUC, eşli | Aşama 2, n = 291 | 0,849 → 0,828; fark −0,021 [−0,073; +0,033] | Sonradan eklendi |
| 5 | Kestirme testi, (a)/(e)/(f) | v1 ve v2(b) | F1 0,02–0,04 düşüyor; AUC ≥ 0,98 kalıyor | Sonradan eklendi |
| 6 | RQ1: Holm, etki büyüklüğü, 0/0 ayrı | v1, n = 557 | D1, D4, D5 alt skorları anlamlı (r = 0,12–0,22; oranlarda 0,49–0,54); D2, D3 değil. D4_ratio'da 0/0 benign'de daha sık (%38 / %29, p = 0,025) | Sonradan eklendi |
| 7 | tenor.com duyarlılığı | Aşama 1 | Malware %56,9 → %84,3 (p = 2·10⁻⁷); AUC farkı +0,081 [−0,004; +0,165] | Sonradan eklendi |

## 1. Amaç

v1'de malware APK'ların önemli bir kısmında beş uyuşmazlık skorunun hepsi sıfır çıktı (D1–D5). Bunun nedeni olarak
"dinamik tetikleme yetersizdi" teşhisi konuldu. v1'deki Monkey olaylarının büyük kısmı uygulamaya ulaşmayan
navigasyon/trackball/genel tuş olaylarıydı (nav %25,5, trackball %15,3, anyevent %13,3). Ayrıca SMS, arama, açılış
yayını ve erişilebilirlik gibi malware'in beklediği olaylar hiç üretilmedi.

v2 bu teşhisi kontrollü bir deneyle sınar. Amaç sonucu iyileştirmek değil, teşhisin doğru olup olmadığını görmektir.
Sonuç ne çıkarsa çıksın raporlanır.

## 2. Ön kayıt

Hipotezler, alt küme seçimi, analizler ve karar kuralı koşulardan önce `ON_KAYIT.md` dosyasına yazıldı
(git dalı `v2`). Şunlar sonuç görüldükten sonra değiştirilmedi:
- whitelist;
- v1 kontrol tabanları (`d3_baseline.csv`, `memory_baseline.json`, yaygın bellek alanları);
- D tanımları ve yalnız-D özellik kümesi (14 sütun);
- model (RF, 500 ağaç, dengeli sınıf ağırlığı, medyan doldurma, StratifiedGroupKFold 5 × 5 seed).

Ön kayıtta olmayan her analiz bu bölümde **"sonradan eklendi"** olarak işaretlidir. Koşu sırasında ve sonrasındaki
değişiklikler (kod sürümü, makine farkı, yeniden denemeler, pcap özeti) `ON_KAYIT.md` §9'da tarihli olarak kayıtlıdır.

**Karar kuralı (önceden):** H1 ancak iki şart birlikte sağlanırsa desteklenmiş sayılır:
- (i) malware'de "en az bir D>0" oranı v2(b)'de v1'e göre artar, kesin McNemar ile p<0,05;
- (ii) yalnız-D modelinde AUC(v2(b)) − AUC(v1) farkının %95 güven aralığı sıfırın üstündedir.

## 3. Yöntem

**Değişiklikler** (yalnız `dynamic/run_one.py` ve `dynamic/agent.js`; v1 kodu ve v1 verisi değişmedi):

1. **Monkey olay dağılımı:** dokunma %60, hareket %20, uygulama değiştirme %10, pinch-zoom %5, majornav %5;
   trackball, nav, anyevent ve sistem tuşları %0. Ayrıca her 5 sn'de ön plan kontrolü yapılır; uygulama ön plandan
   çıkarsa yeniden başlatılır ve bu sayılır.
2. **Tetikleyiciler** (zaman çizelgesi sabit):
   - manifest'te bildirilen erişilebilirlik servisi açılır;
   - bildirim dinleyicisi izni verilir;
   - uygulama SMS rolüne aday ise SMS rolü verilir;
   - 3 gelen SMS (30, 45 ve 140. sn);
   - gelen arama (100. sn) ve kapatılması (112. sn);
   - BOOT_COMPLETED ve bağlantı değişikliği yayınları (90. sn).
3. **D2 ölçümü:** Frida'dan bağımsız olarak, koşu başında ve sonunda veri dizinlerindeki kod dosyalarının hash'leri
   alınır.
4. **Bellek taraması:** tavansız benzersiz host/URL kümesi tutulur. v1 uyumlu ilk 3000 eşleşme ayrıca saklanır.
5. **Port engeli:** yalnız giden 25/465/587/6667 portları (SMTP/IRC) engellenir ve engellenen denemeler sayılır.

**Ölçüm iki şekilde yapıldı:**
- **v2(b):** v1 kuralları. Bellekte yalnız ilk 3000 eşleşme, D2 yalnız Frida.
- **v2(a):** v2 yöntemi. Tavansız bellek, D2 = Frida ∪ veri dizini farkı.

v2(b) − v1 farkı **tetikleme etkisini**, v2(a) − v2(b) farkı **ölçüm etkisini** verir.

**Veri:** Aşama 1 ön kayıttaki kurala göre seçildi:
- 109 malware: aile dağılımı korunarak seçildi; v1'de bütün D'leri sıfır çıkan 48 malware'in hepsi dahil.
- 100 benign: kaynağa göre orantılı seçildi.

Koşular iki makineye (Nisa, Işıl) sınıf, aile ve kaynak dengeli dağıtıldı. Her koşu temiz snapshot'tan başladı ve
180 sn sürdü. 3 malware + 3 benign APK'dan oluşan köprü kümesi iki makinede de koşuldu.

**Uygulama:**
- Gece koşusu 09:00'da kesildi. Aşama 1 iki makinede de tamamlandı; aşama 2'den 49 APK koşmadı.
- Partial/failed koşular iki makinede de bir kez aynı ayarla yeniden denendi.
- Son durum:
  - Nisa: 266 ok, 7 partial.
  - Işıl: 236 ok, 5 partial, 3 failed.
- Kalan sorunların hepsinde uygulama süreci koşu sırasında kapandı ya da Frida bağlantısı koptu.
- Işıl'ın pcap'leri makineden çıkarılmadı, çünkü indirilmiş yük içerebilirler. Yerine ayrıştırılmış özetleri taşındı:
  alan adları, SNI/Host, akışlar ve sayaçlar; yük baytı yok. Bu yol 40 pcap'te pcap'in kendisiyle birebir aynı sonucu
  verdi.

**Analiz kümesi:** aşama 1'de hem v1'de hem v2'de `ok` olan **200 APK** (102 malware, 98 benign). Bunların 104'ü
Nisa'da, 96'sı Işıl'da koştu.

Aşama 1, v1'de bütün D'leri sıfır çıkan malware'leri bilerek fazla içeriyor. Bu yüzden v1 oranları (örneğin malware'de
"en az bir D>0" = %56,9) tüm veri setini temsil etmez. Asıl ölçülen, aynı APK'lardaki eşli değişimdir.

## 4. Sonuçlar (önceden kayıtlı analizler)

### 4.1 Makine etkisi

Aşama 1'de Δ(v2(b) − v1) dağılımı ve "en az bir D>0" oranı host'a göre karşılaştırıldı. 12 testin hiçbirinde
p<0,05 yok; düzeltmesiz en küçük p = 0,18.

Köprü kümesinde D3 iki makinede tamamen eşit, D2 ve D5 büyük ölçüde eşit. D1 ve D4'te ortalamalar yakın, ama tek tek
APK değerleri farklı. Bu bekleniyordu: ağ ve bellek içeriği koşudan koşuya değişir.

İki makinede emülatör sürümleri farklı (37.1.11 / 37.3.10). Birincil sonuçlar bu yüzden host'a göre ayrılmadı.

### 4.2 En az bir D>0 oranı (kesin McNemar)

| Sınıf | n | v1 | v2(b) | v2(a) | v1→v2(b) (0→1 / 1→0) | v2(b)→v2(a) |
|---|---|---|---|---|---|---|
| Malware | 102 | %56,9 | **%90,2** | %91,2 | 35 / 1, p = 1,1·10⁻⁹ | 2 / 1, p = 1 |
| Benign | 98 | %64,3 | %77,6 | %79,6 | 15 / 2, p = 0,002 | 4 / 2, p = 0,69 |

Tetikleme iki sınıfta da gözlenen davranışı artırdı; artış malware'de daha büyük. Ölçüm değişikliği tek başına bu oranı
anlamlı biçimde değiştirmedi.

### 4.3 Her D

| Sınıf | D | v1: medyan [IQR], %>0 | v2(b) | v2(a) |
|---|---|---|---|---|
| Malware | D1 | 0 [0–1], %41 | 1 [1–6], %76 | 2 [1–7], %78 |
| Malware | D2 | 0, %3 | 0, %4 | 0, %7 |
| Malware | D3 | 0, %3 | 0, %3 | 0, %3 |
| Malware | D4 | 1 [0–5,8], %51 | 4 [0–22,5], %73 | 5 [1–22,3], %77 |
| Malware | D5 | 0 [0–0,8], %25 | 0 [0–2,8], %38 | 0 [0–2,8], %38 |
| Benign | D1 | 0 [0–1], %34 | 1 [0–2], %56 | 1 [0–3], %67 |
| Benign | D2 | 0, %4 | 0, %4 | 0, %5 |
| Benign | D3 | 0, %11 | 0, %11 | 0, %11 |
| Benign | D4 | 0,5 [0–4], %50 | 1 [0–9], %62 | 2 [0–12,8], %67 |
| Benign | D5 | 0 [0–1], %32 | 0 [0–2], %35 | 0 [0–2], %35 |

**Wilcoxon işaretli sıra (eşli), Holm (aile başına 10 test):**
- Tetikleme etkisi anlamlı (Holm p<0,05):
  - malware D1 (r = +0,78, p_Holm = 1·10⁻⁷);
  - malware D4 (r = +0,59, p_Holm = 9·10⁻⁵);
  - benign D1 (r = +0,49, p_Holm = 0,02).
- Malware D5 (r = +0,42) ve benign D4 (r = +0,30) düzeltmeden önce p<0,05, Holm sonrası anlamlı değil.
- D2 ve D3'te tetikleme etkisi yok; sıfır olmayan fark çok az.
- Ölçüm etkisi (v2(a) − v2(b)) D1 ve D4'te iki sınıfta da anlamlı (r = +0,58 … +0,97). Tavansız bellek daha çok
  host/URL buluyor.

**Sınıf farkı:** Δ(v2(b) − v1) malware'de benign'den büyük.
- D1: olasılık üstünlüğü 0,63, Mann-Whitney p = 0,001.
- D4: olasılık üstünlüğü 0,58, p = 0,054.

**Ağ alanı görülen APK oranı:**
- Malware: %22,5 → %59,8 (43 / 5, p = 1,4·10⁻⁸).
- Benign: %18,4 → %34,7 (21 / 5, p = 0,002).

### 4.4 Yalnız-D ROC-AUC (aynı 200 APK; RF, gruplu 5 kat × 5 seed; %95 GA tabakalı bootstrap 2000)

| | AUC | %95 GA |
|---|---|---|
| v1 | 0,725 | [0,654; 0,793] |
| v2(b) | **0,827** | [0,762; 0,884] |
| v2(a) (ikincil) | 0,807 | [0,741; 0,866] |
| **Fark v2(b) − v1** | **+0,102** | **[+0,015; +0,189]** |
| Fark v2(a) − v2(b) | −0,019 | [−0,056; +0,018] |

### 4.5 Karar

- (i) Malware'de "en az bir D>0" oranı %56,9'dan %90,2'ye çıktı, McNemar p = 1,1·10⁻⁹. **Sağlandı.**
- (ii) AUC farkının %95 GA'sı [+0,015; +0,189], sıfırın üstünde. **Sağlandı.**

**Ön kayıtlı karar kuralına göre H1 desteklendi:** tetikleme yetersizliği teşhisi doğrulandı.

Ölçüm iyileştirmesi (v2(a)) skorları büyüttü, ama ayırt ediciliğe ek bir katkı yapmadı: AUC farkı −0,019 ve %95 GA
sıfırı içeriyor.

### 4.6 Dışlananlar ve tetikleme betimlemesi

**Dışlananlar:** v1'de `ok` olup v2'de `ok` olmayanlar 7 malware (IRATA 3, Joker 2, Triada 2) ve 2 benign (APKPure).
Oran sınıflar arasında farklı değil (Fisher p = 0,17).

**Tetikleme:**
- Monkey olaylarının %94'ü dokunma/hareket, %6'sı uygulama değiştirme. v1'deki boşa giden olay türleri yok.
- 38 aşama 1 koşusunda uygulamanın başlatıcı aktivitesi olmadığı için Monkey yerine v1'deki dokunma döngüsü kullanıldı.
- Ön planda kalma oranı medyan 0,94, ama 80 koşuda 0,5'in altında.
- Tetikleyici uygulama sayıları:
  - SMS ve gelen arama: 207/207 koşuda uygulandı.
  - Aramanın kapatılması: 35 koşuda başarısız oldu.
  - Yayınlar: 8 koşuda başarısız oldu.
  - Erişilebilirlik: 72/72; bildirim dinleyicisi: 49/49; SMS rolü: 56/59.
- Engellenen SMTP/IRC denemesi: hiç yok.
- v1 kuralıyla bellek taraması koşuların %96'sında ilk 3000 eşleşme tavanına ulaştı. Tavansız taramada belirteç
  tavanına ulaşan koşu olmadı.

## 5. Sonradan eklenen analizler (keşifsel)

### 5.1 Duyarlılık: tenor.com

Pilotta görülmüştü: SMS tetikleyicisi, emülatördeki klavye uygulamasının (Gboard) tenor.com'a GIF trafiği yapmasına yol
açıyor. Bu, APK'dan bağımsız olarak D1'e +1 ekleyebilir. v2(b)'de tenor.com malware'in %22'sinde, benign'in %19'unda
D1 listesinde.

Whitelist dondurulduğu için ana analizde değiştirilmedi. tenor.com çıkarılarak yeniden hesaplandı:

| | Ana analiz | tenor.com hariç |
|---|---|---|
| Malware en az bir D>0 (v1 → v2(b)) | %56,9 → %90,2 | %56,9 → %84,3 (30 / 2, p = 2,5·10⁻⁷) |
| Benign en az bir D>0 (v1 → v2(b)) | %64,3 → %77,6 | %63,3 → %73,5 (12 / 2, p = 0,013) |
| Yalnız-D AUC v1 / v2(b) | 0,725 / 0,827 | 0,728 / 0,810 |
| AUC farkı, %95 GA | +0,102 [+0,015; +0,189] | **+0,081 [−0,004; +0,165]** |

**Yorum:**
- Şart (i) tenor.com olmadan da güçlü biçimde sağlanıyor.
- Şart (ii) bu yapaylığa duyarlı: tenor.com çıkarılınca AUC farkının güven aralığı sıfırın hemen altına iniyor.
- Ön kayıtlı karar değişmez. Ancak "ayırt edicilik arttı" bulgusu sınırda kabul edilmeli: nokta tahmini +0,08 ile +0,10
  arasında, ama aralığın alt ucu sıfıra yakın.

### 5.2 Tablo 6.1 kümeleri v2 verisiyle

**Kurulum:**
- Statik özellikler v1 ile aynı, çünkü APK'lar aynı.
- Dinamik, ağ ve D sütunları v2 koşusundan alındı.
- v2 verisi: aşama 1 ve 2'deki bütün `ok` koşular (n = 496). v1 verisi: tümü (n = 560).
- F1 fold ortalaması (5 kat × 5 seed); AUC, OOF olasılıklarından.

| Küme | v1 RF | v1 XGB | v2(b) RF | v2(b) XGB | v2(a) RF | v2(a) XGB |
|---|---|---|---|---|---|---|
| (a) statik | 0,924 | 0,945 | 0,919 | 0,940 | 0,919 | 0,940 |
| (b) dinamik | 0,756 | 0,748 | 0,762 | 0,781 | 0,776 | 0,782 |
| (c) statik + dinamik | 0,923 | 0,944 | 0,920 | 0,941 | 0,922 | 0,941 |
| (d) yalnız D | 0,693 | 0,670 | 0,694 | 0,694 | 0,682 | 0,696 |
| (e) hepsi | 0,927 | 0,945 | 0,924 | 0,942 | 0,920 | 0,942 |
| (f) statik + D | 0,930 | 0,940 | 0,917 | 0,942 | 0,916 | 0,940 |

**Yalnız-D OOF AUC:**

| | RF | XGB |
|---|---|---|
| v1 | 0,797 | 0,788 |
| v2(b) | 0,787 | 0,792 |
| v2(a) | 0,788 | 0,805 |

**Yorum:**
- Tablo 6.1'in genel resmi değişmedi. Statik özellikler baskın (F1 ≈ 0,92–0,95).
- Dinamik küme XGB'de biraz iyileşti (0,748 → 0,781).
- Yalnız-D kümesi tüm veride aynı düzeyde kaldı.

**Aynı APK'larla eşli karşılaştırma (sonradan eklendi):** yalnız-D, RF, aynı yöntem.

| Eşli küme | n | AUC v1 → v2(b) | Fark, %95 GA | Malware en az bir D>0 | Benign en az bir D>0 |
|---|---|---|---|---|---|
| Aşama 1 (ön kayıtlı) | 200 | 0,725 → 0,827 | +0,102 [+0,015; +0,189] | %56,9 → %90,2 | %64,3 → %77,6 |
| Aşama 2 | 291 | 0,849 → 0,828 | −0,021 [−0,073; +0,033] | %100 → %97,7 | %70,4 → %79,9 (p = 0,006) |
| Aşama 1+2 | 491 | 0,780 → 0,799 | +0,019 [−0,030; +0,068] | %81,2 → %94,4 (p = 3·10⁻⁷) | %68,1 → %79,0 (p = 3·10⁻⁵) |

Aşama 2 tasarım gereği v1'de bütün D'leri sıfır olan hiçbir malware içermiyor; bunların hepsi aşama 1'e alındı. Bu
yüzden aşama 2 malware'inde artış için yer yoktu. Benign'de ise tetikleme gözlenen uyuşmazlığı artırdı ve sınıflar
arasındaki fark daraldı.

**Sonuç:** Ayırt edicilikteki artış, v1'in hiçbir şey göremediği APK'larda yoğunlaşıyor. Tüm eşli kümede (n = 491)
yalnız-D AUC'de anlamlı bir artış yok.

### 5.3 Kestirme testi

`s_target_sdk`, `s_apkid_*` ve androidx/profileinstaller özellikleri (a), (e) ve (f) kümelerinden çıkarıldı:

| | (a) RF | (a) XGB | (e) RF | (e) XGB | (f) RF | (f) XGB |
|---|---|---|---|---|---|---|
| v1, tam | 0,924 | 0,945 | 0,927 | 0,945 | 0,930 | 0,940 |
| v1, kestirmesiz | 0,897 | 0,912 | 0,891 | 0,909 | 0,893 | 0,911 |
| v2(b), tam | 0,919 | 0,940 | 0,924 | 0,942 | 0,917 | 0,942 |
| v2(b), kestirmesiz | 0,890 | 0,923 | 0,890 | 0,923 | 0,888 | 0,921 |

(F1 değerleri.)

- F1 yaklaşık 0,02–0,04 düşüyor. AUC ise 0,98–0,99 düzeyinde kalıyor (en büyük düşüş 0,007).
- Yani bu özellikler sınıflandırmaya katkı veriyor ama sonuçları tek başına taşımıyor. Statik sınıflandırmanın
  yüksekliği yalnız bu kestirmelerden kaynaklanmıyor.

### 5.4 RQ1: Holm düzeltmesi, etki büyüklüğü ve 0/0 kodlaması

**Yöntem:**
- Her D sütununda malware ile benign Mann-Whitney U ile karşılaştırıldı.
- Etki büyüklüğü r = 2U/(n₁n₂) − 1; pozitif değer malware'de daha yüksek demek.
- Holm düzeltmesi 14 sütun üzerinde uygulandı.
- 0/0 kodlaması: D1_ratio'da dinamik alan sayısı 0 ise, D4_ratio'da bellek URL+IP sayısı 0 ise oran tanımsızdır. Bu
  APK'lar oran testinden çıkarıldı. 0/0 payı sınıflar arasında ayrıca Fisher testiyle karşılaştırıldı.

**v1 (tüm veri, test başına n = 551–557):**
- Holm sonrası anlamlı:
  - D1 (r = +0,18), D1_net (+0,22), D1_mem (+0,15), D1_ip_nodns (+0,17);
  - D4 (+0,15), D4_urls (+0,12), D4_ips (+0,18);
  - D5 (+0,13).
- D2 ve D3 anlamlı değil.
- Oranlar 0/0 ayrıldığında:
  - D1_ratio: r = +0,54, p_Holm = 2·10⁻¹⁸.
  - D4_ratio: r = +0,49, p_Holm = 4·10⁻¹⁶.
- 0/0 payı:
  - D1_ratio'da sınıflar arasında aynı: %38 / %37 (p = 0,73).
  - D4_ratio'da benign'de daha fazla: malware %29, benign %38 (p = 0,025).
  - Yani v1'de 0/0'ın 0 olarak kodlanması D4_ratio'yu benign tarafına kaydırıyordu.

**v2(b) (aşama 1+2, test başına n = 490–491):**
- Etki büyüklükleri arttı: D1 r = +0,30, D1_net +0,33, D4 +0,24.
- D2 ve D3 yine anlamlı değil.

Etki büyüklükleri küçük ile orta arasında (|r| ≤ 0,33; oranlarda ≤ 0,54). Sınıflar arası fark gerçek, ama dağılımlar
büyük ölçüde örtüşüyor.

## 6. Sınırlılıklar

- **Kesim:** Gece koşusu 09:00'da kesildi. Aşama 2'den 49 APK koşmadı; aşama 2 yalnız betimsel.
- **Makine farkı:** iki makinede emülatör sürümü farklı (37.1.11 / 37.3.10). Host testleri anlamlı fark göstermedi,
  ama köprü kümesi küçük (6 APK).
- **Tetikleme kapsamı:** Başlatıcısı olmayan malware'de (38 koşu) Monkey düzeltmesi uygulanamadı. Arama kapatma
  komutu %17 başarısız.
- **SMS yapaylığı:** SMS tetikleyicisi klavye uygulaması üzerinden APK'ya ait olmayan bir ağ alanı (tenor.com) üretti;
  bkz. 5.1.
- **Kontrol tabanı:** v1 kontrol tabanı aynı kontrol koşularından çıkarıldığı için kontrol APK'ları v2(b)'de yüksek
  D1/D4 veriyor. Kontroller analiz kümesine girmedi.
- **Kalan partial/failed:** 15 koşu partial/failed kaldı; nedeni uygulama süreci kaybı. Hayatta kalan yanlılığı
  Fisher testiyle sınıflar arasında farklı bulunmadı.
- **Örneklem:** n = 200. AUC güven aralıkları geniş.

## 7. Sonuç

**Önceden kayıtlı soru:** "v1'de dinamik tetikleme yetersiz miydi?" **Evet** (H1 desteklendi).
- v1'de bütün D'leri sıfır olan APK'ları da içeren aşama 1'de, düzeltilmiş tetikleme malware'de en az bir uyuşmazlık
  gözlenen APK oranını %57'den %90'a çıkardı.
- Ağ etkinliği görülen malware oranı %23'ten %60'a çıktı.
- Yalnız-D AUC 0,73'ten 0,83'e yükseldi.

**Bu sonucun sınırları** (sonradan eklenen analizlere göre):
1. **SMS yapaylığına duyarlılık:** tenor.com çıkarılınca aşama 1'deki AUC artışının güven aralığı sıfırı içeriyor
   (+0,08 [−0,004; +0,165]).
2. **Genellenmiyor:** Tüm eşli kümede (n = 491) yalnız-D AUC'de anlamlı bir artış yok (+0,02 [−0,03; +0,07]). Tetikleme
   benign'in skorlarını da yükseltiyor.
3. **Tablo 6.1 değişmedi:** v2 verisiyle de statik özellikler baskın.

**Özet:** v1'deki "her şey sıfır" sonuçlarının ana nedeni yetersiz tetiklemeydi. Tetikleme düzeltildiğinde gözlenen
davranış açıkça arttı. Ama uyuşmazlık skorlarının malware'i benign'den ayırt etme gücü genel olarak artmadı; artış
yalnız v1'in hiçbir şey göremediği APK'larda görüldü.
