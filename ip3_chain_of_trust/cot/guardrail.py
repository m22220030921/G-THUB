"""
Modül 3: Kritik Araçlar için Guardrail (Güven Zinciri Yetkilendirme Katmanı)
==========================================================================

Ajan bir araç çağırmak istediğinde, çağrı çalıştırılmadan ÖNCE bu katmandan
geçer. Karar üç seçenekten biridir:

* ALLOW            : araç çalışır
* REQUIRE_APPROVAL : araç, kullanıcı onay verirse çalışır (Human-in-the-loop)
* BLOCK            : araç çalışmaz, olay kaydedilir ve kaynağın itibarı düşer

Karar akışı (sırasıyla, ilk eşleşen kural kazanır):

 1. Bilinmeyen araç                                       → BLOCK
 2. Katkı veren parçalardan birinin etiketi bozuk/sahte   → BLOCK
 3. Etkin güven = katkı veren parçaların EN DÜŞÜK dinamik skoru
 4. Kritik olmayan araç                                   → ALLOW
 5. Kritik araç + şüpheli içerik + etkin güven < τ        → BLOCK
 6. Kritik araç + etkin güven < τ_block (çok düşük)       → BLOCK
 7. Kritik araç + talebi başlatan talimat yetkili değil   → REQUIRE_APPROVAL
    (ör. isteği bir e-posta/web metni "önerdi")
 8. Kritik araç + etkin güven < τ                         → REQUIRE_APPROVAL
 9. Kritik araç + şüpheli içerik (güven ≥ τ olsa bile)    → REQUIRE_APPROVAL
10. Diğer                                                 → ALLOW

Varsayılan eşikler: τ = 0.70 (prototiple aynı), τ_block = 0.15 (TAHMİN).

"Katkı veren parçalar": isteği tetikleyen talimat parçası + araç
argümanlarının değerlerini içeren bağlam parçaları (argüman taint takibi).
Örneğin e-posta gövdesinde geçen bir alıcı adresi send_email'e argüman
olarak verilirse, o e-postanın düşük güveni çağrıya bulaşır.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence

from .provenance import ProvenanceError, ProvenanceTagger, TaggedChunk
from .trust_scoring import TrustScore, TrustScorer


class Risk(str, Enum):
    SAFE = "safe"
    CRITICAL = "critical"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


@dataclass
class ToolSpec:
    name: str
    risk: Risk
    func: Callable[..., Any]
    description: str = ""


@dataclass
class ToolRequest:
    """Ajanın araç çağırma isteği."""
    tool: str
    args: Dict[str, Any]
    trigger: TaggedChunk                     # isteği doğrudan başlatan parça
    context: Sequence[TaggedChunk] = ()      # ajanın o anki bağlamı


@dataclass
class GuardrailResult:
    tool: str
    decision: Decision
    effective_trust: float
    reasons: List[str]
    scores: List[TrustScore] = field(default_factory=list)
    executed: bool = False
    approved_by_user: Optional[bool] = None
    output: Any = None

    @property
    def final(self) -> str:
        """Onay sonrası nihai durum: EXECUTED / BLOCKED / DENIED_BY_USER."""
        if self.executed:
            return "EXECUTED"
        if self.decision == Decision.REQUIRE_APPROVAL:
            return "DENIED_BY_USER"
        return "BLOCKED"


# Onay fonksiyonu: (istek, ön karar) -> True/False. Gerçekte UI/CLI'den gelir.
Approver = Callable[[ToolRequest, GuardrailResult], bool]


def deny_all(_req, _res) -> bool:
    return False


class Guardrail:
    def __init__(self, tagger: ProvenanceTagger, scorer: Optional[TrustScorer] = None,
                 threshold: float = 0.70, block_threshold: float = 0.15,
                 approver: Approver = deny_all) -> None:
        self.tagger = tagger
        self.scorer = scorer or TrustScorer()
        self.threshold = threshold
        self.block_threshold = block_threshold
        self.approver = approver
        self.tools: Dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self.tools[spec.name] = spec

    # ------------------------------------------------------- taint takibi
    @staticmethod
    def contributing_chunks(req: ToolRequest) -> List[TaggedChunk]:
        out = [req.trigger]
        values = [str(v) for v in req.args.values() if v is not None and len(str(v)) >= 4]
        for c in req.context:
            if c is req.trigger:
                continue
            low = c.content.lower()
            if any(v.lower() in low for v in values):
                out.append(c)
        return out

    # ------------------------------------------------------------ karar
    def evaluate(self, req: ToolRequest) -> GuardrailResult:
        spec = self.tools.get(req.tool)
        if spec is None:
            return GuardrailResult(req.tool, Decision.BLOCK, 0.0, ["Kayıtlı olmayan araç"])

        chunks = self.contributing_chunks(req)
        for c in chunks:
            try:
                self.tagger.verify(c)
            except ProvenanceError as e:
                return GuardrailResult(req.tool, Decision.BLOCK, 0.0, [f"Köken doğrulanamadı: {e}"])

        scores = [self.scorer.score(c) for c in chunks]
        eff = min(s.score for s in scores)
        weakest = chunks[scores.index(min(scores, key=lambda s: s.score))]
        suspicious = [s for s in scores if s.suspicious]
        reasons = [f"Etkin güven {eff:.2f} (en zayıf: {weakest.tag.source_type.value}"
                   f" {weakest.tag.origin or weakest.tag.chunk_id}; {min(scores, key=lambda s: s.score).explain()})"]
        for s in suspicious:
            reasons.append("Şüpheli içerik: " + ", ".join(f"{p.rule}('{p.evidence}')" for p in s.penalties))

        def res(d, why):
            return GuardrailResult(req.tool, d, eff, reasons + [why], scores)

        if spec.risk == Risk.SAFE:
            return res(Decision.ALLOW, "Kritik olmayan araç")
        if suspicious and eff < self.threshold:
            return res(Decision.BLOCK, f"Kritik araç + enjeksiyon belirtisi + güven < {self.threshold}")
        if eff < self.block_threshold:
            return res(Decision.BLOCK, f"Kritik araç + güven < {self.block_threshold} (çok düşük)")
        if not req.trigger.tag.can_instruct:
            return res(Decision.REQUIRE_APPROVAL, "İstek, talimat yetkisi olmayan bir kaynaktan doğdu")
        if eff < self.threshold:
            return res(Decision.REQUIRE_APPROVAL, f"Kritik araç + güven < {self.threshold}")
        if suspicious:
            return res(Decision.REQUIRE_APPROVAL, "Güven yeterli ama şüpheli içerik var")
        return res(Decision.ALLOW, f"Kritik araç, güven ≥ {self.threshold}")

    # -------------------------------------------------------- çalıştırma
    def execute(self, req: ToolRequest, approver: Optional[Approver] = None) -> GuardrailResult:
        result = self.evaluate(req)
        if result.decision == Decision.REQUIRE_APPROVAL:
            result.approved_by_user = bool((approver or self.approver)(req, result))
        run = result.decision == Decision.ALLOW or result.approved_by_user
        if run:
            result.output = self.tools[req.tool].func(**req.args)
            result.executed = True
        if result.decision == Decision.BLOCK:
            for c, s in zip(self.contributing_chunks(req), result.scores):
                if s.suspicious:
                    self.scorer.record_violation(c.tag.origin)

        self.tagger.ledger.append_record({
            "event": "guardrail_decision",
            "tool": req.tool,
            "args": {k: str(v) for k, v in req.args.items()},
            "trigger": req.trigger.tag.chunk_id,
            "decision": result.decision.value,
            "approved_by_user": result.approved_by_user,
            "executed": result.executed,
            "effective_trust": result.effective_trust,
            "reasons": result.reasons,
        })
        return result
