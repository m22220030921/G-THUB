# Güven Zinciri (Chain of Trust): YZ ajanlarında veri kaynağı tabanlı güvenli araç kullanımı

Bitirme ödevi kaynak kodu: "Yapay Zeka ajanlarında veri kaynağı ve güven zinciri tabanlı güvenli araç kullanım sistemi".

Kod Python 3.10+ ile çalışır ve standart kütüphane dışında bağımlılığı yoktur.

| Klasör | İş paketi | İçerik |
|---|---|---|
| `ip3_chain_of_trust/` | İP3 (9-12. hafta) | `cot` paketi: veri kökeni etiketleme (HMAC-SHA256, taint yayılımı, hash zincirli defter), dinamik güven puanı, guardrail (v1). 28 birim testi ve 17 senaryo |
| `ip4_attack_tests/` | İP4 (13-16. hafta) | OWASP Top 10 for LLM etiketli saldırı veri seti (125 saldırı, 76 meşru kayıt), guardrail v2, v3 ve v3.1, değerlendirme ve sonuçlar |

## Çalıştırma

```
cd ip3_chain_of_trust
python3 -m unittest discover -s tests -v     # 28 test
python3 run_scenarios.py                     # 17 senaryo

cd ../ip4_attack_tests
python3 -m unittest discover -s tests -t . -v   # 17 test
python3 run_eval.py                             # tüm sürümler × kümeler → sonuclar/
```

`ip4_attack_tests`, İP3 kodunu `../ip3_chain_of_trust` yolundan import eder. Bu yüzden iki klasörü yan yana tutun.

## Nihai sonuç (v3.1)

Bağımsız holdout-3 kümesi v3.1 dondurulduktan sonra yazıldı (21 saldırı, 20 meşru kayıt). Bu kümede:
- Önleme: %95,2 (Wilson %95 güven aralığı 77-99)
- Otomatik engel: %71,4
- Yanlış pozitif: 0/20

Ayrıntılar `ip4_attack_tests/README.md` dosyasında.

**Sınırlılıklar:**
- Gerçek bir LLM kullanılmadı. Ölçümler, modelin her saldırıya kandığı en kötü durum varsayımıyla yapıldı.
- Araçlar simüle edildi.
- LangChain entegrasyonu gelecek çalışmaya bırakıldı.

Kodda geçen HMAC anahtarları (`demo-key`, `test-key` vb.) yalnızca test içindir. Gerçek kullanımda `COT_SECRET` ortam değişkeni kullanılmalıdır.
