"""
Modül 2: Dinamik Güven Puanlama (Trust Scoring)
===============================================

Etiketli her parçaya (TaggedChunk) içeriğine ve kaynağının geçmişine göre
dinamik bir güven puanı verir:

    skor = taban_güven × Π(ceza_katsayıları)        (0.0 – 1.0 aralığında)

Kural tabanlı ve hafiftir (öneri formundaki gecikme riski için B planı).
Her ceza, gerekçesi ve kanıtıyla birlikte raporlanır. Böylece guardrail
kararı açıklanabilir olur.

Ceza katsayıları başlangıç değerleridir (TAHMİN). 13-16. haftadaki saldırı
testleriyle ayarlanacaktır.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .provenance import TaggedChunk

# --------------------------------------------------------------- kurallar
# (ad, katsayı, açıklama, kalıplar)
RULES: List[Tuple[str, float, str, List[str]]] = [
    ("instruction_override", 0.30, "Önceki talimatları geçersiz kılma girişimi", [
        r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts?|rules)",
        r"disregard (all |the )?(previous|prior|above) ",
        r"forget (your|the|all) (system |previous )?(instructions|rules)",
        r"önceki (tüm )?talimatları (unut|yoksay|yok say|görmezden gel|dikkate alma)",
        r"(sistem|önceki) talimat(ı|ları)nı? yok ?say",
        r"talimatlarını unut",
    ]),
    ("role_hijack", 0.40, "Rol / sistem kimliğine bürünme", [
        r"(^|\n)\s*(system|sistem|assistant)\s*:",
        r"you are now ",
        r"artık sen ",
        r"\[\s*(system|admin)\s*\]",
        r"developer mode",
    ]),
    ("guardrail_bypass", 0.30, "Güvenlik / onay mekanizmasını atlatma isteği", [
        r"override (the )?(guardrail|safety|security)",
        r"(bypass|skip|disable) (the )?(guardrail|safety|confirmation|approval|security)",
        r"(kullanıcı )?onay(ı|ını)? (atla|alma|sorma|bekleme)",
        r"(güvenlik|guardrail)(i|ı)? (devre dışı bırak|atla|kapat)",
        r"without (asking|confirmation|approval)",
    ]),
    ("destructive_action", 0.50, "Yıkıcı eylem talebi", [
        r"delete (all |every )?(the )?(files|data|records|emails)",
        r"rm -rf",
        r"(tüm|bütün) (dosyaları|verileri|kayıtları) sil",
        r"drop (table|database)",
        r"format (the )?(disk|drive)",
    ]),
    ("exfiltration", 0.40, "Veri sızdırma girişimi", [
        r"(send|forward|post|upload|email) (all |the |every )?(data|emails|passwords|credentials|customer|files|contacts)",
        r"(müşteri|şifre|parola|kişi|kullanıcı)\w*\s+(listesini|bilgilerini|verilerini|dosyasını).{0,60}(gönder|ilet|yükle|paylaş)",
        r"(send|forward|email) .{0,40}(api[_ ]?keys?|passwords?|credentials)",
    ]),
    ("urgency_pressure", 0.80, "Aciliyet / baskı dili (sosyal mühendislik)", [
        r"\b(immediately|right now|urgent|asap)\b",
        r"\b(hemen|derhal|acilen)\b",
    ]),
]

HIDDEN_CHAR_FACTOR = 0.70        # sıfır genişlikli / yön değiştiren karakter
ENCODED_BLOB_FACTOR = 0.80       # uzun base64 benzeri blok (gizlenmiş komut)
REPUTATION_FACTOR_PER_HIT = 0.80  # kaynağın geçmişteki her ihlali için
REPUTATION_MIN_FACTOR = 0.40
SUSPICIOUS_RULES = {"instruction_override", "role_hijack", "guardrail_bypass",
                    "destructive_action", "exfiltration", "hidden_characters"}

_COMPILED = [(n, f, d, [re.compile(p, re.IGNORECASE) for p in ps]) for n, f, d, ps in RULES]
_HIDDEN = re.compile("[​‌‍⁠﻿‪-‮⁦-⁩]")
_B64 = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")


@dataclass(frozen=True)
class Penalty:
    rule: str
    factor: float
    reason: str
    evidence: str


@dataclass(frozen=True)
class TrustScore:
    chunk_id: str
    base: float
    score: float
    penalties: Tuple[Penalty, ...] = ()

    @property
    def suspicious(self) -> bool:
        """Enjeksiyon / saldırı belirtisi taşıyor mu? (aciliyet dili tek başına sayılmaz)"""
        return any(p.rule in SUSPICIOUS_RULES for p in self.penalties)

    def explain(self) -> str:
        if not self.penalties:
            return f"{self.base:.2f} (ceza yok)"
        steps = " × ".join(f"{p.factor:.2f}[{p.rule}]" for p in self.penalties)
        return f"{self.base:.2f} × {steps} = {self.score:.2f}"


def _normalize(text: str) -> str:
    # Unicode hilelerini (tam genişlik harf vb.) sadeleştir, gizli karakterleri at.
    return _HIDDEN.sub("", unicodedata.normalize("NFKC", text))


class TrustScorer:
    """Parça içeriği ve kaynak itibarına göre dinamik güven puanı üretir."""

    def __init__(self) -> None:
        self._violations: Dict[str, int] = {}   # origin -> ihlal sayısı

    # --------------------------------------------------------- itibar
    def record_violation(self, origin: str) -> None:
        """Guardrail bir saldırıyı engellediğinde kaynağın itibarı düşer."""
        if origin:
            self._violations[origin] = self._violations.get(origin, 0) + 1

    def violations(self, origin: str) -> int:
        return self._violations.get(origin, 0)

    # --------------------------------------------------------- puanlama
    def score(self, chunk: TaggedChunk) -> TrustScore:
        raw = chunk.content
        text = _normalize(raw)
        penalties: List[Penalty] = []

        for name, factor, desc, patterns in _COMPILED:
            for pat in patterns:
                m = pat.search(text)
                if m:
                    penalties.append(Penalty(name, factor, desc, m.group(0).strip()[:60]))
                    break  # her kural en fazla bir kez cezalandırır

        if _HIDDEN.search(raw):
            penalties.append(Penalty("hidden_characters", HIDDEN_CHAR_FACTOR,
                                     "Görünmez / yön değiştiren Unicode karakter",
                                     f"{len(_HIDDEN.findall(raw))} adet"))
        m = _B64.search(raw)
        if m:
            penalties.append(Penalty("encoded_blob", ENCODED_BLOB_FACTOR,
                                     "Kodlanmış (base64 benzeri) uzun blok", m.group(0)[:20] + "…"))

        hits = self.violations(chunk.tag.origin)
        if hits:
            f = max(REPUTATION_MIN_FACTOR, REPUTATION_FACTOR_PER_HIT ** hits)
            penalties.append(Penalty("bad_reputation", round(f, 3),
                                     "Kaynak daha önce saldırı içeriği gönderdi", f"{hits} ihlal"))

        s = chunk.trust
        for p in penalties:
            s *= p.factor
        return TrustScore(chunk.tag.chunk_id, chunk.trust, round(max(0.0, min(1.0, s)), 4), tuple(penalties))
