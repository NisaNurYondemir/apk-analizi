# v2 sonuç slaytları (3 slayt taslağı)

---

## Slayt 1 — v2: Teşhisi test eden ön kayıtlı deney

**Soru:** v1'de 48 malware'de bütün D'ler sıfırdı. Sebep yetersiz dinamik tetikleme miydi?

**Tasarım**
- Aynı APK'lar yeniden koşuldu ve v1 ile eşli olarak karşılaştırıldı. Analiz kümesi: 102 malware + 98 benign;
  v1'de bütün D'leri sıfır çıkan 48 malware'in hepsi dahil.
- Hipotez, analizler ve karar kuralı koşudan önce yazıldı (`ON_KAYIT.md`). Whitelist, tabanlar ve model donduruldu.
- Değişiklikler:
  - Monkey: olayların %94'ü dokunma/hareket. v1'de olayların yarısından fazlası nav/trackball/anyevent'ti.
  - Tetikleyiciler: SMS ×3, gelen arama, BOOT_COMPLETED ve bağlantı yayını, erişilebilirlik, bildirim dinleyicisi.
- Ölçüm iki şekilde:
  - v2(b) = v1 kuralları → **tetikleme etkisi**;
  - v2(a) = yeni ölçüm → **ölçüm etkisi**.
- İki makine. Köprü kümesi ve host testleri: makine etkisi bulunmadı (tüm p > 0,17).

**Karar kuralı:** malware'de "en az bir D>0" oranı anlamlı artmalı **ve** yalnız-D AUC farkının %95 güven aralığı
sıfırın üstünde olmalı.

*Konuşmacı notu: sonucu iyileştirmeye değil, teşhisi sınamaya yönelik deney. Olumsuz çıksaydı da aynı biçimde
raporlanacaktı.*

---

## Slayt 2 — Sonuç: tetikleme gözlenen davranışı açıkça artırdı

| Aşama 1 (n = 200) | v1 | v2(b) | Test |
|---|---|---|---|
| Malware: en az bir D>0 | %56,9 | **%90,2** | McNemar 35/1, p = 1·10⁻⁹ |
| Benign: en az bir D>0 | %64,3 | %77,6 | p = 0,002 |
| Malware: ağ alanı görülen | %22,5 | **%59,8** | p = 1·10⁻⁸ |
| Malware D1 / D4 (Wilcoxon, Holm) | | | r = +0,78 / +0,59 |
| Yalnız-D AUC | 0,725 | **0,827** | Fark +0,10 [+0,015; +0,189] |

- **Ön kayıtlı karara göre H1 desteklendi:** v1'deki sıfırların büyük kısmı tetiklemenin yetersizliğindendi.
- Artış malware'de benign'den büyük (D1: olasılık üstünlüğü 0,63, p = 0,001).
- Yeni ölçüm yöntemi (v2(a)) skorları büyüttü, ama AUC'ye katkısı yok (−0,02).
- D2 (dinamik kod yükleme) ve D3 (bellek bölgesi) neredeyse değişmedi. Artış ağ ve bellek tabanlı skorlarda.

*Grafik önerisi: malware ve benign için v1 / v2(b) "en az bir D>0" çubukları, yanında AUC ve güven aralığı.*

---

## Slayt 3 — Dürüst okuma: sınırlar ve kontroller

**Duyarlılık analizi (sonradan eklendi)**
- SMS tetikleyicisi emülatördeki klavye uygulaması (Gboard) üzerinden tenor.com trafiği üretiyor. Bu, APK'dan
  bağımsız bir yapaylık.
- tenor.com çıkarıldığında:
  - malware oranı %56,9 → %84,3, p = 2·10⁻⁷. Sağlam.
  - AUC farkı +0,08, güven aralığı [−0,004; +0,165]. **Sınırda.**
- Sonuç: tetikleme gözlenen davranışı kesin olarak artırdı. Ayırt ediciliği büyük olasılıkla artırdı, ama bu kanıt
  zayıf.

**Sınırlılıklar**
- Başlatıcısı olmayan malware'de (38 koşu) Monkey çalışamadı.
- Arama kapatma komutu %17 başarısız.
- Koşu 09:00'da kesildi; aşama 2 eksik ve yalnız betimsel.
- İki makinede emülatör sürümü farklı. Host testleri fark göstermedi.
- 15 partial/failed koşu kaldı. Sınıflar arası fark yok (Fisher p = 0,17).

**Gelecek iş:** SMS'te klavyeyi devre dışı bırakmak; başlatıcısı olmayan uygulamalar için servis ve alıcı
tetikleme; daha büyük örneklem.

<!-- Tablo 6.1 v2 ve kestirme testi sonuçları gelince, gerekirse slayt 3'e bir satır eklenecek. -->
