# Rapor sayıları (otomatik üretildi — elle değiştirmeyin)

Üretim: 2026-12-17T16:23:32  ·  Veri kökü: `(from-features) /tmp/ozf`

- **n_ok_runs**: 557
- **n_model_rows**: 555
- **n_malware**: 269
- **n_benign**: 286
- **benign_malware_ratio**: 1.063197026022305
- **n_groups_malware**: 29
- **n_groups_benign**: 286
- **n_excluded_no_static**: 2
- **scan_capped_share_malware**: 0.8736059479553904
- **scan_capped_share_benign**: 0.9440559440559441
- **n_controls**: 6
- **n_controls_excluded**: 5
- **counts_reset_method**: {'restart': 555}
- **counts_ui_driver**: {'monkey': 480, 'tap_loop': 75}
- **counts_launch**: {'launch_then_attach': 551, 'no_process': 4}
- **best_model_on_e_all**: XGB

## Metrikler (gruplu 5-fold × 5 seed, ort. ± std) — metrics_summary.csv

| Set | Model | Acc | Prec | Rec | F1 | Train (sn) | Test (ms/APK) | TN | FP | FN | TP |
|---|---|---|---|---|---|---|---|---|---|---|---|
| a_static | RF | 0.937±0.060 | 0.985±0.018 | 0.883±0.126 | 0.926±0.076 | 1.09 | 1.333 | 1411 | 19 | 157 | 1188 |
| a_static | XGB | 0.951±0.042 | 0.978±0.017 | 0.920±0.085 | 0.946±0.048 | 0.40 | 0.290 | 1402 | 28 | 107 | 1238 |
| b_dynamic | RF | 0.784±0.059 | 0.819±0.054 | 0.710±0.108 | 0.758±0.077 | 1.07 | 1.360 | 1220 | 210 | 390 | 955 |
| b_dynamic | XGB | 0.779±0.046 | 0.818±0.043 | 0.704±0.101 | 0.752±0.063 | 0.17 | 0.043 | 1217 | 213 | 399 | 946 |
| c_static+dyn | RF | 0.937±0.064 | 0.985±0.018 | 0.884±0.135 | 0.926±0.083 | 1.12 | 1.379 | 1411 | 19 | 156 | 1189 |
| c_static+dyn | XGB | 0.953±0.046 | 0.982±0.016 | 0.919±0.093 | 0.947±0.053 | 0.41 | 0.283 | 1407 | 23 | 109 | 1236 |
| d_D_only | RF | 0.730±0.063 | 0.770±0.058 | 0.629±0.129 | 0.687±0.094 | 1.06 | 1.360 | 1180 | 250 | 499 | 846 |
| d_D_only | XGB | 0.715±0.059 | 0.766±0.060 | 0.597±0.125 | 0.664±0.090 | 0.11 | 0.032 | 1183 | 247 | 543 | 802 |
| e_all | RF | 0.938±0.064 | 0.986±0.017 | 0.886±0.134 | 0.927±0.082 | 1.14 | 1.361 | 1412 | 18 | 154 | 1191 |
| e_all | XGB | 0.953±0.045 | 0.980±0.019 | 0.922±0.089 | 0.948±0.052 | 0.44 | 0.284 | 1405 | 25 | 105 | 1240 |
| f_static+D | RF | 0.943±0.057 | 0.989±0.017 | 0.894±0.122 | 0.934±0.072 | 1.13 | 1.383 | 1415 | 15 | 143 | 1202 |
| f_static+D | XGB | 0.952±0.041 | 0.979±0.016 | 0.920±0.082 | 0.947±0.047 | 0.36 | 0.274 | 1404 | 26 | 108 | 1237 |

## Temporal split — temporal_split.csv

Kesim tarihi 2024-11-04; F1=0.819, Recall=0.728, Precision=0.937 (train 388, test 167)

## Ablation — ablation.csv

| Set | Çıkarılan | F1 tam | F1 çıkarılmış | ΔF1 |
|---|---|---|---|---|
| e_all | D1 | 0.9481 | 0.9484 | -0.0004 |
| e_all | D2 | 0.9481 | 0.9484 | -0.0003 |
| e_all | D3 | 0.9481 | 0.9490 | -0.0009 |
| e_all | D4 | 0.9481 | 0.9483 | -0.0003 |
| e_all | D5 | 0.9481 | 0.9483 | -0.0002 |
| f_static+D | D1 | 0.9469 | 0.9447 | +0.0021 |
| f_static+D | D2 | 0.9469 | 0.9436 | +0.0033 |
| f_static+D | D3 | 0.9469 | 0.9430 | +0.0038 |
| f_static+D | D4 | 0.9469 | 0.9499 | -0.0030 |
| f_static+D | D5 | 0.9469 | 0.9459 | +0.0010 |

## Obfuscated/packed alt küme — obfuscated_packed_subset.csv

| Alt küme | Set | n | F1 |
|---|---|---|---|
| flag_obfuscated | a_static | 216 | 0.9525 |
| flag_obfuscated | c_static+dyn | 216 | 0.9501 |
| flag_obfuscated | e_all | 216 | 0.9524 |
| flag_obfuscated | f_static+D | 216 | 0.9554 |
| flag_packed | a_static | 145 | 0.9696 |
| flag_packed | c_static+dyn | 145 | 0.9687 |
| flag_packed | e_all | 145 | 0.9688 |
| flag_packed | f_static+D | 145 | 0.9688 |
| any_obf_or_packed | a_static | 293 | 0.9581 |
| any_obf_or_packed | c_static+dyn | 293 | 0.9578 |
| any_obf_or_packed | e_all | 293 | 0.9586 |
| any_obf_or_packed | f_static+D | 293 | 0.9592 |
| apkid_packed | a_static | 110 | 0.927 |
| apkid_packed | c_static+dyn | 110 | 0.9171 |
| apkid_packed | e_all | 110 | 0.9194 |
| apkid_packed | f_static+D | 110 | 0.925 |
| apkid_obfuscated | a_static | 36 | 0.9872 |
| apkid_obfuscated | c_static+dyn | 36 | 0.9905 |
| apkid_obfuscated | e_all | 36 | 0.9905 |
| apkid_obfuscated | f_static+D | 36 | 0.9937 |
| apkid_any | a_static | 141 | 0.9472 |
| apkid_any | c_static+dyn | 141 | 0.9421 |
| apkid_any | e_all | 141 | 0.9435 |
| apkid_any | f_static+D | 141 | 0.9485 |

## Malware vs benign D skorları — d_scores_mannwhitney_bootstrap.csv

| Skor | Medyan M | Medyan B | U | p | Ort. farkı %95 GA |
|---|---|---|---|---|---|
| D1 | 1 | 0 | 45222 | 8.20e-05 | [-10.6, 1.92] |
| D2 | 0 | 0 | 39111 | 2.67e-01 | [0.119, 1.79] |
| D3 | 0 | 0 | 36748 | 7.42e-02 | [-0.29, 0.0846] |
| D4 | 2 | 1 | 43552 | 1.78e-03 | [-26.9, 6.46] |
| D5 | 0 | 0 | 43659 | 1.48e-03 | [13.1, 33.1] |
| D1_ratio | 0.429 | 0 | 48570 | < 1e-16 | [0.168, 0.311] |
| D4_ratio | 0.892 | 0.25 | 49873 | < 1e-16 | [0.163, 0.305] |
| D3_growth | 0 | 0 | 37509 | 2.04e-02 | [-0.212, -0.00677] |

## RQ3 — alt kümelerde eşli ΔF1 (bootstrap %95 GA) — rq3_subset_paired.csv

| Set 1 − Set 2 | Alt küme | n (malware) | F1 set1 | F1 set2 | ΔF1 | %95 GA |
|---|---|---|---|---|---|---|
| e_all − c_static+dyn | tum_veri | 555 (269) | 0.9502 | 0.9493 | +0.0009 | [-0.0021, +0.0038] |
| e_all − c_static+dyn | flag_obfuscated | 216 (108) | 0.9524 | 0.9501 | +0.0022 | [-0.0026, +0.0069] |
| e_all − c_static+dyn | flag_packed | 145 (121) | 0.9688 | 0.9687 | +0.0001 | [-0.0024, +0.0026] |
| e_all − c_static+dyn | any_obf_or_packed | 293 (173) | 0.9586 | 0.9578 | +0.0008 | [-0.0022, +0.0038] |
| e_all − c_static+dyn | apkid_packed | 110 (57) | 0.9194 | 0.9171 | +0.0023 | [-0.0036, +0.0094] |
| e_all − c_static+dyn | apkid_obfuscated | 36 (32) | 0.9905 | 0.9905 | +0.0000 | [+0.0000, +0.0000] |
| e_all − c_static+dyn | apkid_any | 141 (86) | 0.9435 | 0.9421 | +0.0014 | [-0.0023, +0.0058] |
| e_all − a_static | tum_veri | 555 (269) | 0.9502 | 0.9483 | +0.0019 | [-0.0036, +0.0076] |
| e_all − a_static | flag_obfuscated | 216 (108) | 0.9524 | 0.9525 | -0.0001 | [-0.0087, +0.0087] |
| e_all − a_static | flag_packed | 145 (121) | 0.9688 | 0.9696 | -0.0009 | [-0.0061, +0.0046] |
| e_all − a_static | any_obf_or_packed | 293 (173) | 0.9586 | 0.9581 | +0.0006 | [-0.0056, +0.0068] |
| e_all − a_static | apkid_packed | 110 (57) | 0.9194 | 0.9270 | -0.0076 | [-0.0204, +0.0021] |
| e_all − a_static | apkid_obfuscated | 36 (32) | 0.9905 | 0.9872 | +0.0033 | [+0.0000, +0.0109] |
| e_all − a_static | apkid_any | 141 (86) | 0.9435 | 0.9472 | -0.0037 | [-0.0119, +0.0028] |

## Eşli karşılaştırma (RQ2) — paired_tests.csv (Nadeau & Bengio düzeltmeli t-testi)

| Model | Set 1 | Set 2 | ΔF1 ort. ± std | Set 1 daha iyi (fold payı) | t | p |
|---|---|---|---|---|---|---|
| RF | e_all | c_static+dyn | +0.0013 ± 0.0110 | 0.36 | 0.22 | 8.28e-01 |
| RF | d_D_only | b_dynamic | -0.0705 ± 0.0930 | 0.20 | -1.41 | 1.72e-01 |
| RF | c_static+dyn | a_static | -0.0003 ± 0.0132 | 0.44 | -0.05 | 9.61e-01 |
| RF | e_all | a_static | +0.0010 ± 0.0118 | 0.36 | 0.15 | 8.82e-01 |
| RF | f_static+D | a_static | +0.0077 ± 0.0089 | 0.64 | 1.60 | 1.22e-01 |
| XGB | e_all | c_static+dyn | +0.0011 ± 0.0070 | 0.28 | 0.28 | 7.78e-01 |
| XGB | d_D_only | b_dynamic | -0.0884 ± 0.0845 | 0.12 | -1.94 | 6.39e-02 |
| XGB | c_static+dyn | a_static | +0.0006 ± 0.0143 | 0.32 | 0.08 | 9.40e-01 |
| XGB | e_all | a_static | +0.0017 ± 0.0137 | 0.32 | 0.23 | 8.24e-01 |
| XGB | f_static+D | a_static | +0.0005 ± 0.0077 | 0.20 | 0.11 | 9.14e-01 |
