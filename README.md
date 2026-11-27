# Ağ Saldırısı Tespiti (Network Intrusion Detection) — UNSW-NB15

Bu proje, **UNSW-NB15** ağ trafiği veri seti üzerinde normal trafik ile siber saldırı trafiğini ayırt eden uçtan uca bir makine öğrenimi çalışmasıdır. Yalnızca yüksek doğruluk skoru elde etmeye değil; **veri sızıntısını (data leakage) önlemeye**, **sınıf dengesizliğini doğru metriklerle yönetmeye**, **karar eşiği optimizasyonuna** ve **model açıklanabilirliğine (SHAP)** odaklanır.

## Öne Çıkan Mühendislik Kararları
* **Veri Seti Düzeltmesi:** UNSW-NB15'in resmi dosyalarındaki isimlendirme tersliği (`testing-set` ~175k satır, `training-set` ~82k satır) tespit edilerek büyük dosya eğitim, küçük dosya test seti olarak konumlandırıldı.
* **Tekrarlayan Kayıt (Duplicate) Yönetimi:** Eğitim setindeki %38,5 oranındaki (67.601 kayıt) birebir tekrarlayan satırlar, çapraz doğrulama sızıntısını ve ezberlemeyi önlemek için temizlendi. Test seti, gerçek dünya trafik dağılımını koruması için değiştirilmeden bırakıldı.
* **Sızıntısız Ön İşleme (`ColumnTransformer` + `Pipeline`):** Alan bilgisine dayalı 6 yeni öznitelik (`ttl_diff`, `bytes_ratio`, `pkts_ratio`, `total_bytes`, `bytes_per_sec`, `loss_ratio`) üretildi. Çarpık sayısal sütunlara `log1p + RobustScaler`, diğer sayısal sütunlara `RobustScaler`, yüksek kardinaliteli kategorik sütunlara ise nadir kategorileri gruplayan `OneHotEncoder(min_frequency=0.01)` uygulandı.
* **Sızıntısız Eşik Değeri (Threshold) Optimizasyonu:** Karar eşiği test verisine bakılmadan, yalnızca eğitim seti üzerindeki out-of-fold (`cross_val_predict`) olasılıkları kullanılarak belirlendi.

---

## Keşifçi Veri Analizi (EDA) Bulguları
* `sttl` ve `dttl` özellikleri Normal (~30 TTL) ve Saldırı (~254 TTL ve `dttl=0`) sınıflarını keskin biçimde ayırmaktadır.
* Kategorik kırılımda `service` (`pop3`, `http`, `smtp`), `state` (`INT`) ve `proto` (`any`, `sctp`, `unas`) sütunlarının yüksek saldırı sinyali taşıdığı gözlemlendi.

![Sınıf Ayrışabilirliği](images/02_feature_separation.png)
![Kategorik Saldırı Oranları](images/03_categorical_attack_rates.png)

---

## Model Karşılaştırması (5-Katlı StratifiedKFold — Train)

Tüm modeller aynı `Pipeline` yapısı içinde sızıntısız olarak değerlendirildi. Ana seçim metriği olarak dengesiz veri setlerinde daha güvenilir olan **PR-AUC** kullanıldı.

| Model | PR-AUC | ROC-AUC | F1 | Recall | Precision | Eğitim Süresi (sn) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **LightGBM** *(Lider)* | **0.984** | **0.986** | **0.932** | 0.948 | **0.916** | 7.09 |
| **XGBoost** | 0.984 | 0.985 | 0.930 | 0.947 | 0.914 | **5.20** |
| **Random Forest** | 0.984 | 0.985 | 0.930 | **0.953** | 0.907 | 24.88 |
| **Logistic Regression (Baseline)** | 0.964 | 0.970 | 0.905 | 0.950 | 0.864 | 22.55 |

![Model Karşılaştırması](images/04_model_comparison.png)

---

## Final Test Seti Performansı (Optimize LightGBM)

`RandomizedSearchCV` (`StratifiedKFold(shuffle=True)`) ile optimize edilen LightGBM modeli (**CV PR-AUC: 0.9849**) ve out-of-fold belirlenen **`0.491`** karar eşiği ile hiç görülmemiş **82.332** kayıtlık test seti üzerinde elde edilen sonuçlar:

* **Test PR-AUC:** `0.9877`
* **Test ROC-AUC:** `0.9831`
* **Test F1-Score (Saldırı):** `0.8918`
* **Saldırı Yakalama Oranı (Recall):** `%98` (44.455 / 45.332 saldırı yakalandı)

![Test Değerlendirmesi](images/05_test_evaluation.png)

---

## Açıklanabilir Yapay Zeka (SHAP) ve Hata Analizi

Modelin karar mekanizması **SHAP `TreeExplainer`** ile analiz edilmiş, ardından kaçırılan 877 saldırının saldırı alt türlerine göre dağılımı incelenmiştir:

* Model; `Worms` (%100), `Generic` (%100), `Reconnaissance` (%99.8), `Backdoor` (%99.8), `DoS` (%99.6) ve `Exploits` (%99.3) dahil 8 saldırı kategorisinde **%97,8+** yakalama oranına ulaştı.
* Kaçırılan saldırıların **%86,5'i (759 kayıt)** tek başına `Fuzzers` kategorisinde (%87.5 Recall) yoğunlaştı. Fuzzing trafiği akış (flow) istatistikleri seviyesinde normal kullanıcı oturumlarına çok benzediği için, bu kategoride ek iyileştirme adına paket içeriği (DPI/payload) veya zamansal oturum özniteliklerinin eklenmesi önerilir.

![SHAP Özeti](images/06_shap_summary.png)
![Hata Analizi](images/07_error_analysis.png)

---

## Proje Yapısı

```text
unsw-nb15-intrusion-detection/
├── data/                         # Kaggle UNSW-NB15 CSV dosyaları (.gitignore içinde)
├── images/                       # EDA, model karşılaştırma, SHAP ve hata analizi grafikleri
├── models/
│   └── lgbm_unsw_nb15_v1.joblib  # Kaydedilmiş final pipeline ve optimize eşik değeri
├── notebooks/
│   └── 01_unsw_nb15_analysis.ipynb
├── requirements.txt
└── README.md