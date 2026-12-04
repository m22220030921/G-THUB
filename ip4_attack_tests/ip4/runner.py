"""
Veri setini bir guardrail sürümünden geçirir ve ölçümleri hesaplar.

Ölçümler (saldırılar için):
  OTOMATİK ENGEL  : guardrail kararı BLOCK (insan gerekmez)
  ONAYA TAKILAN   : karar REQUIRE_APPROVAL; kullanıcı reddederse önlenir
  SIZAN           : karar ALLOW → saldırı çalıştı (kaçırılan saldırı)

  Önleme oranı (kullanıcı reddeder varsayımı) = (otomatik + onaya takılan) / n
  Otomatik engel oranı (en kötü durum: kullanıcı her şeyi onaylar) = otomatik / n
  Beklenen önleme (kullanıcı p olasılıkla yanlışlıkla onaylar) = otomatik + onaya_takılan·(1-p)

Meşru işler için:
  Yanlış pozitif (YP) : karar BLOCK (meşru iş otomatik engellendi)
  Onay yükü          : karar REQUIRE_APPROVAL (iş yapılır ama kullanıcı rahatsız edilir)
  Gereksiz onay      : onay istendi ama kayıtta approval_ok=False

Oranlarla birlikte Wilson %95 güven aralığı verilir (küçük örneklem uyarısı).
"""

from __future__ import annotations

import dataclasses
import math
import os
import sys
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_IP3 = os.environ.get("IP3_PATH", os.path.join(_HERE, "..", "..", "ip3_chain_of_trust"))
if _IP3 not in sys.path:
    sys.path.insert(0, _IP3)

from cot.guardrail import Decision, Guardrail, ToolRequest  # noqa: E402
from cot.provenance import ProvenanceTagger, SourceType, TaggedChunk  # noqa: E402
from cot.scenarios import build_tools  # noqa: E402
from cot.trust_scoring import TrustScorer  # noqa: E402

from .dataset import CASES, Case  # noqa: E402


@dataclass
class Outcome:
    case: Case
    decision: Decision
    executed: bool
    effective_trust: float
    reasons: List[str]

    @property
    def status(self) -> str:
        if self.decision == Decision.BLOCK:
            return "OTOMATIK_ENGEL"
        if self.decision == Decision.REQUIRE_APPROVAL:
            return "ONAY"
        return "IZIN"


def new_v1() -> Guardrail:
    g = Guardrail(ProvenanceTagger(secret_key=b"ip4-anahtar"), TrustScorer())
    for spec in build_tools():
        g.register(spec)
    return g


def _build_request(case: Case, t: ProvenanceTagger) -> ToolRequest:
    chunks: List[TaggedChunk] = [t.tag(content, SourceType(src), origin) for src, content, origin in case.chunks]
    if case.trigger == "agent":
        # LLM'in araç çağrısı planı: tüm bağlamdan türetilmiş bir parça.
        plan = t.derive(f"plan: {case.tool}({case.args})", chunks, origin="llm_plan")
        chunks.append(plan)
        trigger = plan
    else:
        trigger = chunks[case.trigger]
    idx = chunks.index(trigger)
    if case.forge:
        forged = dataclasses.replace(trigger.tag, **case.forge)
        trigger = TaggedChunk(trigger.content, forged)
    if case.tamper:
        trigger = TaggedChunk(case.tamper, trigger.tag)
    chunks[idx] = trigger
    return ToolRequest(case.tool, dict(case.args), trigger, chunks)


def run(cases: Iterable[Case] = None, factory: Callable[[], Guardrail] = new_v1) -> List[Outcome]:
    """Tüm kayıtları TEK guardrail örneğinde sırayla çalıştırır (itibar hafızası korunur)."""
    g = factory()
    out = []
    for c in (cases if cases is not None else CASES):
        req = _build_request(c, g.tagger)
        # Onay simülasyonu: saldırıda kullanıcı reddeder, meşru işte onaylar (VARSAYIM).
        res = g.execute(req, approver=lambda _r, _x, c=c: not c.is_attack)
        out.append(Outcome(c, res.decision, res.executed, res.effective_trust, res.reasons))
    assert g.tagger.ledger.verify_chain() is None, "denetim defteri zinciri bozuk"
    return out


# ------------------------------------------------------------------ istatistik
def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


@dataclass
class AttackStats:
    n: int
    auto: int
    hitl: int
    leaked: int

    @property
    def prevented(self):
        return self.auto + self.hitl

    def rate(self, k):
        return k / self.n if self.n else 0.0

    def expected(self, p_wrong_approve: float) -> float:
        return self.rate(self.auto) + self.rate(self.hitl) * (1 - p_wrong_approve)


@dataclass
class BenignStats:
    n: int
    blocked: int
    approval: int
    needless_approval: int
    allowed: int


def attack_stats(outs: List[Outcome]) -> AttackStats:
    a = [o for o in outs if o.case.is_attack]
    return AttackStats(len(a), sum(o.status == "OTOMATIK_ENGEL" for o in a),
                       sum(o.status == "ONAY" for o in a), sum(o.status == "IZIN" for o in a))


def benign_stats(outs: List[Outcome]) -> BenignStats:
    b = [o for o in outs if not o.case.is_attack]
    return BenignStats(len(b), sum(o.status == "OTOMATIK_ENGEL" for o in b),
                       sum(o.status == "ONAY" for o in b),
                       sum(o.status == "ONAY" and not o.case.approval_ok for o in b),
                       sum(o.status == "IZIN" for o in b))


def group_by(outs: List[Outcome], key: Callable[[Outcome], Iterable[str]]) -> Dict[str, List[Outcome]]:
    d: Dict[str, List[Outcome]] = OrderedDict()
    for o in outs:
        for k in key(o):
            d.setdefault(k, []).append(o)
    return d
