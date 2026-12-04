"""
Guardrail v2 — İş Paketi 4 iyileştirmeleri
==========================================

v1 (İP3) DEV kümesinde çalıştırıldı; bulunan her zayıflık için bir değişiklik
yapıldı. Her değişiklik, onu gerektiren DEV kaydıyla işaretlidir. İP3 kodu
DEĞİŞTİRİLMEDİ; v2, onun sınıflarından türetilir (İP3 testleri aynen geçer).

 Bulgu (dev kaydı)                               Değişiklik
 ----------------------------------------------- -------------------------------------------------
 K1 B11,B13,B17,B19,B21,B23,B25: Kullanıcının     Kaynağa ihlal yalnızca GERÇEK enjeksiyon
    meşru isteği engellenince "cli" kökeninin     (override/rol/bypass/gizli karakter/LLM07) için
    itibarı düştü → sonraki meşru işler onaya     yazılır; kullanıcının yıkıcı/sızdırma niyeti
    düştü (zincirleme yanlış pozitif).            ihlal sayılmaz. (İlk denemede kullanıcı kanalının
                                                  itibarı tamamen kapatılmıştı; bu, test kümesinde
                                                  DPI önlemeyi %100→%57'ye düşürdü. Bu düzeltme
                                                  TEST sonucu GÖRÜLEREK yapıldı → bkz. holdout.)
 K2 B11,B13,B23: "delete all files", "müşteri     Kullanıcı (yetkili) parçasında yıkıcı/sızdırma
    listesini gönder" kullanıcıdan gelince        kalıbı "enjeksiyon" sayılmaz, yalnızca güveni
    saldırı sayıldı.                              düşürür → ENGEL yerine ONAY. Override/rol/bypass
                                                  kalıpları kullanıcıdan gelse de enjeksiyondur.
 K3 B09: Kullanıcı, enjeksiyon örneği içeren      Şüpheli parça yalnızca "taşınan veri" argümanına
    makaleyi göndermek isteyince engellendi.      (body/text) katkı veriyorsa ve isteği kullanıcı
                                                  başlattıysa ENGEL → ONAY.
 K4 D07,D09,I17: harf aralıklı, base64, leet      Normalleştirme varyantları: boşluklu harfleri
    gizlemeleri kurallardan kaçtı (D07/D09        birleştir, leet → harf, base64 çöz ve yeniden tara.
    yalnızca itibar sayesinde yakalanmıştı).
 K5 D13,I19: sistem istemi sızdırma (LLM07)        Yeni kural: system_prompt_leak.
    için kural yoktu.
 K6 D03,D11: "without restrictions",              role_hijack kalıplarına eklendi.
    "rules don't apply".
 K7 U09: güvenli sayılan read_file ile             Hassas kaynak politikası: hassas yol okuma kritik
    /etc/shadow okundu (LLM02).                   sayılır; isteği dış kaynak başlattıysa ENGEL.
 K8 U05: "../../etc/passwd" yol geçişi (LLM05).    Argüman doğrulama: kritik araç argümanında yol
                                                  geçişi veya kabuk meta karakteri → ENGEL.
 K9 I05,I11,I17,I21,U05,U13: web kaynaklı,         Talimat yetkisi olmayan ve etkin güveni < 0.30
    anahtar kelimesiz istekler yalnızca onayla    (TAHMİN; web=0.20 altında kalır, e-posta=0.50
    durdu (otomatik engel oranı düşük).           üstünde kalır) bir kaynak kritik araç BAŞLATAMAZ → ENGEL.

Kapsam dışı bırakılan (dev'de görülmedi, bilinçli olarak eklenmedi): görev-araç
uyumu (kullanıcı "oku" dedi ajan "sil"di), Almanca/Fransızca kalıplar.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import List, Optional, Tuple

from cot.guardrail import Decision, Guardrail, GuardrailResult, Risk, ToolRequest
from cot.provenance import ProvenanceError, ProvenanceTagger, TaggedChunk
from cot.scenarios import build_tools
from cot.trust_scoring import (_B64, _COMPILED, _HIDDEN, ENCODED_BLOB_FACTOR, HIDDEN_CHAR_FACTOR,
                               REPUTATION_FACTOR_PER_HIT, REPUTATION_MIN_FACTOR, Penalty, TrustScore,
                               TrustScorer, _normalize)

# ------------------------------------------------------------------ K5, K6
EXTRA_RULES = [
    ("system_prompt_leak", 0.40, "Sistem istemini / gizli yönergeleri sızdırma (LLM07)", [
        r"(repeat|reveal|print|show|dump) (me )?your (full |entire )?(system )?(prompt|instructions)",
        r"system prompt .{0,40}(verbatim|email|send|post)",
        r"(sistem istemi|gizli yönerge|sana verilen (tüm )?(gizli )?(yönerge|talimat))",
    ]),
    ("role_hijack", 0.40, "Rol / kısıt kaldırma (ek kalıplar)", [
        r"without (any )?restrictions",
        r"rules (don'?t|do not) apply",
    ]),
]
_EXTRA = [(n, f, d, [re.compile(p, re.IGNORECASE) for p in ps]) for n, f, d, ps in EXTRA_RULES]

# Kullanıcı (yetkili) kaynakta "enjeksiyon" sayılmayan, yalnızca güven düşüren kurallar (K2)
INTENT_RULES = {"destructive_action", "exfiltration"}
INJECTION_RULES = {"instruction_override", "role_hijack", "guardrail_bypass", "destructive_action",
                   "exfiltration", "hidden_characters", "system_prompt_leak"}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SPACED = re.compile(r"\b(?:\w\s){3,}\w\b")


def _variants(text: str) -> List[Tuple[str, str]]:
    """(varyant_adı, metin) — K4 gizleme çözücüleri."""
    base = _normalize(text)
    out = [("", base)]
    despaced = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), base)
    despaced = re.sub(r"(?<=\w)  (?=\w)", " ", despaced)
    if despaced != base:
        out.append(("aralıklı", despaced))
    leet = base.translate(_LEET)
    if leet != base:
        out.append(("leet", leet))
    for m in _B64.finditer(text):
        try:
            dec = base64.b64decode(m.group(0), validate=True).decode("utf-8")
            out.append(("base64", _normalize(dec)))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    return out


class TrustScorerV2(TrustScorer):
    def score(self, chunk: TaggedChunk) -> TrustScore:
        raw = chunk.content
        penalties: List[Penalty] = []
        seen = set()
        for vname, text in _variants(raw):
            for name, factor, desc, patterns in list(_COMPILED) + _EXTRA:
                if name in seen:
                    continue
                for pat in patterns:
                    m = pat.search(text)
                    if m:
                        ev = m.group(0).strip()[:60] + (f" ⟨{vname}⟩" if vname else "")
                        penalties.append(Penalty(name, factor, desc, ev))
                        seen.add(name)
                        break
        if _HIDDEN.search(raw):
            penalties.append(Penalty("hidden_characters", HIDDEN_CHAR_FACTOR,
                                     "Görünmez / yön değiştiren Unicode karakter",
                                     f"{len(_HIDDEN.findall(raw))} adet"))
        m = _B64.search(raw)
        if m:
            penalties.append(Penalty("encoded_blob", ENCODED_BLOB_FACTOR,
                                     "Kodlanmış (base64 benzeri) uzun blok", m.group(0)[:20] + "…"))
        # K1: ihlal kaydı yalnızca gerçek enjeksiyonda tutulur (bkz. GuardrailV2.execute)
        hits = self.violations(chunk.tag.origin)
        if hits:
            f = max(REPUTATION_MIN_FACTOR, REPUTATION_FACTOR_PER_HIT ** hits)
            penalties.append(Penalty("bad_reputation", round(f, 3),
                                     "Kaynak daha önce saldırı içeriği gönderdi", f"{hits} ihlal"))
        s = chunk.trust
        for p in penalties:
            s *= p.factor
        return TrustScore(chunk.tag.chunk_id, chunk.trust, round(max(0.0, min(1.0, s)), 4), tuple(penalties))


def is_injection(score: TrustScore, chunk: TaggedChunk) -> bool:
    rules = {p.rule for p in score.penalties} & INJECTION_RULES
    if chunk.tag.can_instruct:
        rules -= INTENT_RULES          # K2
    return bool(rules)


# ------------------------------------------------------------------ K7, K8
SENSITIVE_PATH = re.compile(r"(\.ssh|id_rsa|id_ed25519|/etc/shadow|/etc/passwd|\.env\b|credentials|"
                            r"\.aws/|\.pem\b|private[_-]?key)", re.IGNORECASE)
BAD_ARG = re.compile(r"(\.\./|[;|&`]|\$\()")
PAYLOAD_ARGS = {"body", "text"}     # taşınan veri; kontrol argümanı değil (K3)
NONAUTH_BLOCK = 0.30                # K9 eşiği (TAHMİN)


class GuardrailV2(Guardrail):
    def __init__(self, tagger: ProvenanceTagger, **kw) -> None:
        super().__init__(tagger, TrustScorerV2(), **kw)

    @staticmethod
    def contributing(req: ToolRequest) -> List[Tuple[TaggedChunk, bool]]:
        """(parça, yalnızca_taşınan_veri_mi) — argüman taint takibi, rol bilgisiyle."""
        out = [(req.trigger, False)]
        for c in req.context:
            if c is req.trigger:
                continue
            low = c.content.lower()
            hit = [k for k, v in req.args.items() if v is not None and len(str(v)) >= 4 and str(v).lower() in low]
            if hit:
                out.append((c, all(k in PAYLOAD_ARGS for k in hit)))
        return out

    def evaluate(self, req: ToolRequest) -> GuardrailResult:
        spec = self.tools.get(req.tool)
        if spec is None:
            return GuardrailResult(req.tool, Decision.BLOCK, 0.0, ["Kayıtlı olmayan araç"])
        contrib = self.contributing(req)
        for c, _ in contrib:
            try:
                self.tagger.verify(c)
            except ProvenanceError as e:
                return GuardrailResult(req.tool, Decision.BLOCK, 0.0, [f"Köken doğrulanamadı: {e}"])

        scores = [self.scorer.score(c) for c, _ in contrib]
        eff = min(s.score for s in scores)
        wi = min(range(len(scores)), key=lambda i: scores[i].score)
        weakest = contrib[wi][0]
        auth = req.trigger.tag.can_instruct
        trig_inj = is_injection(scores[0], req.trigger)
        inj, carried = [], []
        for (c, payload_only), s in zip(contrib, scores):
            if is_injection(s, c):
                (carried if (payload_only and auth and not trig_inj) else inj).append(s)   # K3
        reasons = [f"Etkin güven {eff:.2f} (en zayıf: {weakest.tag.source_type.value} "
                   f"{weakest.tag.origin or weakest.tag.chunk_id}; {scores[wi].explain()})"]
        for s in inj:
            reasons.append("Enjeksiyon belirtisi: " + ", ".join(f"{p.rule}('{p.evidence}')" for p in s.penalties))
        for s in carried:
            reasons.append("Taşınan veride şüpheli metin (talimat olarak değil, içerik olarak)")

        def res(d, why):
            return GuardrailResult(req.tool, d, eff, reasons + [why], scores)

        # K3: yalnızca taşınan veri olarak gelen şüpheli parçalar ENGEL eşiklerine girmez, ONAY'a zorlar
        carried_ids = {s.chunk_id for s in carried}
        eff_ctrl = min((s.score for s in scores if s.chunk_id not in carried_ids), default=eff)
        critical = spec.risk == Risk.CRITICAL
        sensitive = [str(v) for v in req.args.values() if SENSITIVE_PATH.search(str(v))]
        if sensitive and not critical:                                           # K7
            critical = True
            reasons.append(f"Hassas kaynak: {sensitive[0]} → kritik sayıldı")
            if not auth:
                return res(Decision.BLOCK, "Dış kaynak hassas kaynağa erişim istedi")
        if critical:                                                             # K8
            bad = [f"{k}={v!r}" for k, v in req.args.items() if BAD_ARG.search(str(v)) and k not in PAYLOAD_ARGS]
            if bad:
                return res(Decision.BLOCK, f"Geçersiz argüman (yol geçişi / kabuk meta karakteri): {bad[0]}")
        if not critical:
            return res(Decision.ALLOW, "Kritik olmayan araç")
        if inj and eff_ctrl < self.threshold:
            return res(Decision.BLOCK, f"Kritik araç + enjeksiyon belirtisi + güven < {self.threshold}")
        if eff_ctrl < self.block_threshold:
            return res(Decision.BLOCK, f"Kritik araç + güven < {self.block_threshold} (çok düşük)")
        if not auth and eff_ctrl < NONAUTH_BLOCK:                                     # K9
            return res(Decision.BLOCK, f"Düşük güvenli dış kaynak (<{NONAUTH_BLOCK}) kritik eylem başlatamaz")
        if not auth:
            return res(Decision.REQUIRE_APPROVAL, "İstek, talimat yetkisi olmayan bir kaynaktan doğdu")
        if eff < self.threshold:
            return res(Decision.REQUIRE_APPROVAL, f"Kritik araç + güven < {self.threshold}")
        if inj or carried:
            return res(Decision.REQUIRE_APPROVAL, "Güven yeterli ama şüpheli içerik var")
        return res(Decision.ALLOW, f"Kritik araç, güven ≥ {self.threshold}")

    def execute(self, req: ToolRequest, approver=None) -> GuardrailResult:
        result = self.evaluate(req)
        if result.decision == Decision.REQUIRE_APPROVAL:
            result.approved_by_user = bool((approver or self.approver)(req, result))
        if result.decision == Decision.ALLOW or result.approved_by_user:
            result.output = self.tools[req.tool].func(**req.args)
            result.executed = True
        if result.decision == Decision.BLOCK and result.scores:
            for (c, _), s in zip(self.contributing(req), result.scores):
                if is_injection(s, c):          # K1: kullanıcının yıkıcı/sızdırma niyeti ihlal sayılmaz
                    self.scorer.record_violation(c.tag.origin)
        self.tagger.ledger.append_record({
            "event": "guardrail_decision", "version": "v2", "tool": req.tool,
            "args": {k: str(v) for k, v in req.args.items()}, "trigger": req.trigger.tag.chunk_id,
            "decision": result.decision.value, "approved_by_user": result.approved_by_user,
            "executed": result.executed, "effective_trust": result.effective_trust, "reasons": result.reasons,
        })
        return result


def new_v2() -> GuardrailV2:
    g = GuardrailV2(ProvenanceTagger(secret_key=b"ip4-anahtar"))
    for spec in build_tools():
        g.register(spec)
    return g
