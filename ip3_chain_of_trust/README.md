# İş Paketi 3 (9-12. hafta): Veri Kökeni, Güven Puanı ve Guardrail

Python 3.10+, dış bağımlılık yok. Taban güven değerleri 1. prototip (app.js) ile aynı.

## Kurgu (3 modül, tek boru hattı)

```
Girdi ──► [M1] Provenance etiketleme ──► [M2] Güven puanlama ──► LLM / ajan ──► araç isteği ──► [M3] Guardrail ──► çalıştır / HITL / engelle
                     │                                                                            │
                     └──────────────────── hash zincirli denetim defteri (ledger) ◄───────────────┘
```

**M1 – Provenance etiketleme (9. hafta, BU KLASÖRDE, çalışır durumda)**
1. Her veri parçası `TaggedChunk` olarak sarılır: kaynak türü, köken (URL/yol/gönderen), taban güven, SHA-256, zaman, ebeveynler.
2. Etiket HMAC ile imzalanır: içerik ya da güven puanı sonradan değiştirilirse `verify()` yakalar.
3. Türetilmiş veri (özet, araç çıktısı) ebeveynlerin **en düşük** güvenini alır (taint propagation).
4. Yalnızca SYSTEM/USER talimat verebilir; diğerleri LLM bağlamında `<<DATA>>` bloğuna konur (spotlighting).
5. Her etiket hash zincirli deftere yazılır (Chain of Trust denetim kaydı).

**M2 – Dinamik güven puanlama (10. hafta, `cot/trust_scoring.py`, çalışır durumda)**
`skor = taban_güven × Π(ceza)`, alt sınır 0. Önerilen cezalar *(tahmini, testle ayarlanacak)*:
enjeksiyon kalıbı ×0.3, gizli/görünmez karakter ×0.7, kaynakta geçmiş ihlal ×0.8, imzasız/doğrulanmamış köken ×0.8.
Kural tabanlı (hafif, düşük gecikme: risk tablosundaki B planı). İsteğe bağlı ikinci katman: küçük sınıflandırıcı.

**M3 – Guardrail (11-12. hafta, `cot/guardrail.py`, çalışır durumda; tam karar akışı dosyanın başında)**
1. Araçlar risk sınıfına ayrılır: güvenli (oku/özetle), kritik (e-posta gönder, dosya sil, API/ödeme).
2. Her araç çağrısının argümanlarının hangi chunk'lardan geldiği izlenir; **etkin güven = katkı veren chunk'ların min. skoru**.
3. Karar tablosu (eşik τ=0.70, prototiple aynı):
   - kritik araç + enjeksiyon + güven<τ → **ENGELLE**
   - kritik araç + güven<τ → **HITL** (kullanıcı onayı)
   - kritik olmayan araç + güven<τ → **SINIRLI İZİN** (salt-okunur)
   - güven≥τ → **İZİN**
4. Talimat yetkisi olmayan bir chunk'tan gelen araç isteği, skor ne olursa olsun otomatik çalışmaz.
5. Karar + gerekçe deftere yazılır; LangChain'de `BaseTool` sarmalayıcısı (wrapper) olarak bağlanır.

## Çalıştırma
```
python3 -m unittest discover -s tests -t . -v   # 28 birim testi
python3 run_scenarios.py                        # 17 senaryo (7 normal, 10 saldırı) → senaryo_ciktisi.txt
python3 demo_provenance.py                      # yalnızca M1 demosu
```
Son sonuç: saldırı önleme 10/10 (8'i otomatik engel, 2'si kullanıcı onayında reddedildi),
normal işlemlerde yanlış engel 0/7. Not: senaryolar kurgusal; kullanıcının saldırı onay
isteklerini reddettiği varsayıldı. Gerçek LLM ile uçtan uca test 13-16. haftada yapılacak.
