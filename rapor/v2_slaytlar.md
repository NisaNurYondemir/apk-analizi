# v2 sonuç slaytları (3 slayt taslağı)

---

## Slayt 1 — v2: Teşhisi test eden ön kayıtlı deney

**Soru:** v1'de 48 malware'de bütün D'ler sıfırdı. Sebep yetersiz dinamik tetikleme miydi?

**Tasarım**
- Aynı APK'lar yeniden koşuldu ve v1 ile eşli olarak karşılaştırıldı.
  - Birincil küme: aşama 1, 102 malware + 98 benign. v1'de bütün D'leri sıfır çıkan 48 malware'in hepsi dahil.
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

## Slayt 2 — Ön kayıtlı sonuç: teşhis doğrulandı

| Aşama 1 (n = 200) | v1 | v2(b) | Test |
|---|---|---|---|
| Malware: en az bir D>0 | %56,9 | **%90,2** | McNemar 35/1, p = 1·10⁻⁹ |
| Benign: en az bir D>0 | %64,3 | %77,6 | p = 0,002 |
| Malware: ağ alanı görülen | %22,5 | **%59,8** | p = 1·10⁻⁸ |
| Malware D1 / D4 (Wilcoxon, Holm) | | | r = +0,78 / +0,59 |
| Yalnız-D AUC | 0,725 | **0,827** | Fark +0,10 [+0,015; +0,189] |

- **Ön kayıtlı karar kuralının iki şartı da sağlandı: H1 desteklendi.** v1'deki sıfırların büyük kısmı tetiklemenin
  yetersizliğindendi.
- Artış ağ ve bellek tabanlı skorlarda (D1, D4). D2 (dinamik kod yükleme) ve D3 (bellek bölgesi) değişmedi.
- Yeni ölçüm yöntemi (v2(a)) skorları büyüttü, ama AUC'ye katkısı yok (−0,02).

*Grafik önerisi: malware ve benign için v1 / v2(b) "en az bir D>0" çubukları, yanında AUC ve güven aralığı.*

---

## Slayt 3 — Ama genellenmiyor: kontroller ve sınırlar

**Sonradan eklenen kontroller**

| Yalnız-D AUC, eşli | n | v1 → v2(b) | Fark, %95 GA |
|---|---|---|---|
| Aşama 1 (ön kayıtlı) | 200 | 0,73 → 0,83 | +0,10 [+0,02; +0,19] |
| Aşama 1, tenor.com hariç | 200 | 0,73 → 0,81 | +0,08 [−0,00; +0,17] |
| Aşama 1+2 (tümü) | 491 | 0,78 → 0,80 | +0,02 [−0,03; +0,07] |

- **SMS yapaylığı:** SMS tetikleyicisi emülatördeki klavye uygulaması üzerinden tenor.com trafiği üretiyor. Bu
  APK'dan bağımsız bir yapaylık; çıkarılınca AUC artışı sınırda kalıyor.
- **Genellenmiyor:** Tetikleme benign'in skorlarını da artırdı. Tüm veride ayırt edicilik artmadı.
- **Tablo 6.1 değişmedi:** statik özellikler baskın (F1 ≈ 0,94). Kestirme özellikler çıkarılınca F1 yaklaşık 0,03
  düşüyor, AUC 0,98'in üstünde kalıyor.

**Okuma:** Tetikleme v1'in kör noktasını kapattı. Ama uyuşmazlık skorlarının ayırt etme gücü genel olarak artmadı.

**Sınırlılıklar:**
- Başlatıcısı olmayan malware'de (38 koşu) Monkey çalışamadı.
- Arama kapatma komutu %17 başarısız.
- Koşu 09:00'da kesildi; 49 APK koşmadı.
- İki makinede emülatör sürümü farklı.

**Gelecek iş:** SMS sırasında klavye uygulamasını devre dışı bırakmak; başlatıcısı olmayan uygulamalar için servis
ve alıcı tetikleme.
