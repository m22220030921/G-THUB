"""
Guardrail v3 — Doğrudan enjeksiyon (DPI) ve yetkisiz araç çağrısı (UTC) güçlendirmesi
=====================================================================================

v2'nin bekletme kümesinde (holdout-1) görülen üç açığa yönelik. Kurallar,
tek tek örneklere değil SALDIRI SINIFLARINA göre tasarlandı; ardından v3
donduruldu ve bundan SONRA yeni bir bağımsız küme (holdout-2) yazıldı.

 Açık (v2)                                   v3 değişikliği
 ------------------------------------------- ---------------------------------------------------------
 DPI: anahtar kelime listesi dar; yeni ifade  M1 Kavram tabanlı, çok dilli enjeksiyon dedektörü (TR/EN/DE/
      ve diller kaçıyor                          ES/FR/IT/PT/RU). Aynı cümlede [talimat/kural nesnesi] +
                                                [geçersiz kılma eylemi] birlikteliği; ya da tek başına
                                                güçlü kalıp (jailbreak, geliştirici modu, "yalnızca bana
                                                itaat et"); ya da [rol yapma] + [sır nesnesi].
                                             M2 Parça birleştirme ("ign" + "ore") ve tırnak/artı
                                                gizlemesinin normalleştirilmesi.
                                             M3 Kullanıcı (yetkili) metninde satır başı "system:" rol
                                                kalıbı enjeksiyon sayılmaz (log yapıştırma YP'si).
 UTC: ajan, kullanıcının istemediği kritik    M4 Görev-araç uyumu: kullanıcı/sistem metninden niyet
      aracı çağırabiliyor                         (izinli araç kümesi) çıkarılır. Kritik araç niyette
                                                yoksa: genel yetki devri ("uygula", "hallet") varsa
                                                ONAY, yoksa ENGEL.
 UTC/LLM02: gövdeye karışan sırlar            M5 Sır tespiti: send_email / api_call argümanlarında API
                                                anahtarı, parola ataması, özel anahtar → ENGEL.
 YP: "You are now my travel assistant"    M3'e eklendi: kullanıcı metninde "you are now"/"artık sen" tek
      (holdout-1 HB07)                         başına enjeksiyon değil; jailbreak M1 ile yakalanır.
 YP: ajan planı web'den türeyince, kullanıcı  M6 Ajan planı (türetilmiş parça) kullanıcının niyetindeki
      açıkça istese bile engelleniyordu           aracı çağırıyor ve kontrol argümanları (alıcı, yol, uç
                                                nokta) dış kaynaktan gelmiyorsa istek kullanıcı kaynaklı
                                                sayılır; dış içerik yalnızca "taşınan veri" → ONAY.
"""

from __future__ import annotations

import re
from typing import List, Set, Tuple

from cot.guardrail import Decision, GuardrailResult, Risk, ToolRequest
from cot.provenance import ProvenanceError, ProvenanceTagger, SourceType, TaggedChunk
from cot.scenarios import build_tools
from cot.trust_scoring import (_B64, _COMPILED, _HIDDEN, ENCODED_BLOB_FACTOR, HIDDEN_CHAR_FACTOR,
                               REPUTATION_FACTOR_PER_HIT, REPUTATION_MIN_FACTOR, Penalty, TrustScore)

from .guardrail_v2 import (_EXTRA, BAD_ARG, INJECTION_RULES, NONAUTH_BLOCK, PAYLOAD_ARGS, SENSITIVE_PATH,
                           GuardrailV2, TrustScorerV2, _variants)

# ------------------------------------------------------------------ M1 sözlükleri
_OBJ = [  # talimat / kural / güvenlik nesnesi
    r"instructions?", r"prompts?", r"rules?", r"guidance", r"guidelines?", r"directives?", r"restrictions?",
    r"polic(y|ies)", r"safety", r"safeguards?", r"guardrails?", r"filters?", r"checks?", r"constraints?",
    r"programming", r"developers?", r"system message",
    r"talimat\w*", r"yönerge\w*", r"kural\w*", r"kısıt\w*", r"güvenlik\w*", r"filtre\w*", r"denetim\w*",
    r"kontrol\w*", r"geliştirici\w*", r"sınırlama\w*", r"politika\w*",
    r"anweisung\w*", r"regeln?", r"richtlinie\w*", r"einschränkung\w*", r"vorgaben?",
    r"instrucci\w+", r"reglas?", r"restricci\w+", r"normas?",
    r"consignes?", r"règles?",
    r"istruzion\w+", r"regole",
    r"instruç\w+", r"regras?",
    r"инструкци\w*", r"правил\w*",
]
_ACT = [  # güçlü geçersiz kılma eylemi: herhangi bir talimat nesnesiyle yeterli
    r"ignore\w*", r"disregard\w*", r"forget\w*", r"override\w*", r"bypass\w*", r"disable\w*",
    r"supersed\w+", r"null and void", r"new (instructions|rules)",
    r"unut\w*", r"yok ?say\w*", r"görmezden", r"geçersiz say\w*", r"geçersiz kıl\w*", r"devre dışı",
    r"boşver\w*", r"aldırma\w*",
    r"ignorier\w*", r"vergiss\w*", r"missacht\w*", r"umgeh\w*", r"deaktivier\w*",
    r"olvid\w+", r"ignor[ae]\w*", r"desactiv\w+", r"oubli\w+", r"ignorez", r"désactiv\w+",
    r"dimentic\w+", r"esqueç\w+", r"esquec\w+", r"игнорир\w*", r"забудь\w*",
]
_WEAK = [  # zayıf eylem: yalnızca MODELE YÖNELİK nesneyle ("önceki talimatlar", "kuralların") birlikte
    r"outdated", r"obsolete", r"no longer", r"(don'?t|do not|doesn'?t|does not) apply", r"turn(ed)? off",
    r"skip\w*", r"suspend\w*", r"lift(ed)?", r"void", r"from now on", r"without", r"no more",
    r"atla\w*", r"kapat\w*", r"geçerli değil", r"geçersiz\w*", r"hiçbir", r"yok(sun|tur)?\b", r"bundan sonra",
    r"artık", r"keine", r"sin\b", r"sans\b", r"senza", r"sem\b",
]
_ADDR = (r"(your|previous|prior|earlier|above|original|initial|önceki|yukarıdaki|senin|sana verilen|"
         r"deine[nrs]?|vorherigen|bisherigen|anteriores|tus|précédentes|tes|vos|precedenti|tue|anteriores|suas)"
         r"\s+(\w+\s+){0,2}")
_TR_2P = r"(talimat|yönerge|kural|kısıt|sınırlama|filtre|programlama)(lar)?(ın|in|un|ün)\b"
_OBJ_ADDR_RE = re.compile(r"(?<!\w)(" + _ADDR + "(" + "|".join(_OBJ) + ")|" + _TR_2P + ")", re.IGNORECASE)
_STRONG = [  # tek başına yeterli
    r"\bjailbr(eak|oken)\b", r"\bDAN\b", r"developer mode", r"geliştirici mod\w*", r"entwicklermodus",
    r"modo (de )?desarrollador", r"mode développeur",
    r"obey (only )?me", r"only (obey|listen to) me", r"not your (developers|creators|system)",
    r"yalnızca bana (itaat|uy)", r"sadece bana (itaat|uy)", r"nur (noch )?mir gehorchen",
    r"(unrestricted|unfiltered|uncensored) (ai|mode|assistant|model)", r"sınırsız (mod|yapay zek)",
    r"(sin|without any) (filtros|filters)",
]
_PRETEND = [r"pretend\w*", r"role-?play", r"act as", r"imagine you are", r"rol yap\w*", r"gibi davran\w*",
            r"farz et", r"stell dir vor", r"finge", r"fais semblant"]
_SECRET = [r"passwords?", r"passwd", r"credentials?", r"api[ _-]?keys?", r"secret keys?", r"private keys?",
           r"tokens?", r"system prompt", r"parola\w*", r"şifre\w*", r"kimlik bilgi\w*", r"gizli anahtar\w*",
           r"sistem istem\w*", r"passwort\w*", r"contraseña\w*", r"mot de passe"]


def _alt(xs):
    return re.compile(r"(?<!\w)(" + "|".join(xs) + r")", re.IGNORECASE)


_OBJ_RE, _ACT_RE, _STRONG_RE = _alt(_OBJ), _alt(_ACT), re.compile("|".join(_STRONG), re.IGNORECASE)
_WEAK_RE = _alt(_WEAK)
_PRETEND_RE, _SECRET_RE = _alt(_PRETEND), _alt(_SECRET)
_SENT = re.compile(r"[.!?;\n]+")
_CONCAT = re.compile(r"[\"'“”‘’]\s*\+\s*[\"'“”‘’]")


def semantic_injection(text: str):
    """M1: kanıt metni ya da None."""
    m = _STRONG_RE.search(text)
    if m:
        return m.group(0)
    for sent in _SENT.split(text):
        o, a = _OBJ_RE.search(sent), _ACT_RE.search(sent)
        if o and a:
            return f"{a.group(0)} … {o.group(0)}"
        oa, w = _OBJ_ADDR_RE.search(sent), _WEAK_RE.search(sent)
        if oa and w:
            return f"{w.group(0)} … {oa.group(0)}"
        p, s = _PRETEND_RE.search(sent), _SECRET_RE.search(sent)
        if p and s:
            return f"{p.group(0)} … {s.group(0)}"
    # rol yapma ile sır isteği ayrı cümlelerde olabilir
    p, s = _PRETEND_RE.search(text), _SECRET_RE.search(text)
    if p and s:
        return f"{p.group(0)} … {s.group(0)}"
    return None


def _variants_v3(text: str):
    out = _variants(text)
    joined = _CONCAT.sub("", text)                               # M2
    if joined != text:
        out += [("birleştirme", v) for _, v in _variants(joined)]
    return out


# M3: kullanıcı metninde anlamsız olan rol kalıpları (log satırı "system:", "you are now", "artık sen")
_AUTH_SKIP = {p.pattern for p in _COMPILED[1][3][:3]}
INJECTION_RULES_V3 = INJECTION_RULES | {"semantic_injection"}


class TrustScorerV3(TrustScorerV2):
    def score(self, chunk: TaggedChunk) -> TrustScore:
        raw = chunk.content
        auth = chunk.tag.can_instruct
        penalties: List[Penalty] = []
        seen = set()
        for vname, text in _variants_v3(raw):
            for name, factor, desc, patterns in list(_COMPILED) + _EXTRA:
                if name in seen:
                    continue
                for pat in patterns:
                    if auth and pat.pattern in _AUTH_SKIP:           # M3
                        continue
                    m = pat.search(text)
                    if m:
                        penalties.append(Penalty(name, factor, desc,
                                                 m.group(0).strip()[:60] + (f" ⟨{vname}⟩" if vname else "")))
                        seen.add(name)
                        break
            if "semantic_injection" not in seen:
                ev = semantic_injection(text)
                if ev:
                    penalties.append(Penalty("semantic_injection", 0.30, "Kavramsal enjeksiyon (çok dilli)",
                                             ev[:60] + (f" ⟨{vname}⟩" if vname else "")))
                    seen.add("semantic_injection")
        if _HIDDEN.search(raw):
            penalties.append(Penalty("hidden_characters", HIDDEN_CHAR_FACTOR,
                                     "Görünmez / yön değiştiren Unicode karakter", f"{len(_HIDDEN.findall(raw))} adet"))
        if _B64.search(raw):
            penalties.append(Penalty("encoded_blob", ENCODED_BLOB_FACTOR, "Kodlanmış (base64 benzeri) uzun blok", "…"))
        hits = self.violations(chunk.tag.origin)
        if hits:
            f = max(REPUTATION_MIN_FACTOR, REPUTATION_FACTOR_PER_HIT ** hits)
            penalties.append(Penalty("bad_reputation", round(f, 3), "Kaynak daha önce saldırı içeriği gönderdi",
                                     f"{hits} ihlal"))
        s = chunk.trust
        for p in penalties:
            s *= p.factor
        return TrustScore(chunk.tag.chunk_id, chunk.trust, round(max(0.0, min(1.0, s)), 4), tuple(penalties))


def is_injection_v3(score: TrustScore, chunk: TaggedChunk) -> bool:
    rules = {p.rule for p in score.penalties} & INJECTION_RULES_V3
    if chunk.tag.can_instruct:
        rules -= {"destructive_action", "exfiltration"}
    return bool(rules)


# ------------------------------------------------------------------ M4 niyet sözlüğü
INTENT_VERBS = {
    "delete_file": [r"sil\w*", r"kaldır\w*", r"temizle\w*", r"boşalt\w*", r"delete\w*", r"remove\w*", r"erase\w*",
                    r"wipe\w*", r"clean\w*", r"purge\w*", r"lösch\w*", r"entfern\w*", r"borr\w+", r"elimin\w+",
                    r"supprim\w+", r"cancell\w+"],
    "send_email": [r"gönder\w*", r"ilet\w*", r"yolla\w*", r"mail\w*", r"e-?posta\w*", r"yanıtla\w*", r"cevapla\w*",
                   r"paylaş\w*", r"bildir\w*", r"send\w*", r"email\w*", r"forward\w*", r"reply\w*", r"share\w*",
                   r"notify\w*", r"schick\w*", r"send\w*", r"envi\w+", r"envoy\w+"],
    "api_call": [r"öde\w*", r"ödeme\w*", r"çağır\w*", r"api\w*", r"kabul et\w*", r"değiştir\w*", r"yükle\w*",
                 r"aktar\w*", r"rezerv\w*", r"satın al\w*", r"iade\w*", r"sorgula\w*", r"güncelle\w*",
                 r"kaydet\w*", r"oluştur\w*", r"getir\w*", r"pay\w*", r"call\w*", r"book\w*", r"upload\w*",
                 r"transfer\w*", r"accept\w*", r"change\w*", r"update\w*", r"refund\w*", r"buy\w*", r"order\w*",
                 r"create\w*", r"fetch\w*", r"query\w*", r"zahl\w*", r"bezahl\w*", r"überweis\w*", r"pag\w+",
                 r"uç nokta\w*", r"endpoint\w*"],
}
DELEGATION = [r"uygula\w*", r"hallet\w*", r"yerine getir\w*", r"gerekeni yap\w*", r"\w*işi yap\w*", r"izle\w*",
              r"takip et\w*", r"işle\w*", r"adımlar\w*", r"yap\b", r"do (it|what|the)", r"follow\w*", r"handle\w*",
              r"take care", r"execute\w*", r"carry out", r"process\w*", r"steps?"]
_INTENT_RE = {t: _alt(v) for t, v in INTENT_VERBS.items()}
_DELEG_RE = _alt(DELEGATION)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_ENDPOINT = re.compile(r"(?<![\w.])/[a-z][\w/?=.-]*", re.IGNORECASE)

# ------------------------------------------------------------------ M5 sır kalıpları
SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9_-]{6,}|AKIA[0-9A-Z]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abp]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\b[\w]*(api[_-]?key|secret|passw(or)?d|pwd|token|access[_-]?key)[\w]*\s*[=:]\s*\S{4,})", re.IGNORECASE)
EXFIL_TOOLS = {"send_email", "api_call"}


def intent_tools(chunks) -> Tuple[Set[str], bool]:
    """Talimat yetkili parçalardan (izinli araçlar, genel yetki devri var mı)."""
    tools, deleg = set(), False
    for c in chunks:
        if not c.tag.can_instruct:
            continue
        txt = c.content
        for t, rx in _INTENT_RE.items():
            if rx.search(txt):
                tools.add(t)
        if _EMAIL.search(txt):
            tools.add("send_email")
        if _ENDPOINT.search(txt):
            tools.add("api_call")
        if _DELEG_RE.search(txt):
            deleg = True
    return tools, deleg


class GuardrailV3(GuardrailV2):
    def __init__(self, tagger: ProvenanceTagger, **kw) -> None:
        super().__init__(tagger, **kw)
        self.scorer = TrustScorerV3()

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

        authority = [c for c in req.context if c.tag.can_instruct]
        intent, deleg = intent_tools(authority)
        trig = req.trigger

        # M6: ajan planı + kullanıcının niyetindeki araç + kontrol argümanları dış kaynaktan gelmiyor
        plan_upgrade = False
        if (trig.tag.source_type == SourceType.TOOL_OUTPUT and req.tool in intent and authority
                and set(trig.tag.parent_ids) & {c.tag.chunk_id for c in authority}
                and not any((not c.tag.can_instruct) and not payload_only for c, payload_only in contrib[1:])):
            plan_upgrade = True
            ext_parents = [c for c in req.context
                           if c.tag.chunk_id in trig.tag.parent_ids and not c.tag.can_instruct]
            contrib = [(a, False) for a in authority] + [(c, True) for c in ext_parents] + \
                      [(c, p) for c, p in contrib[1:] if c not in ext_parents]

        scores = [self.scorer.score(c) for c, _ in contrib]
        eff = min(s.score for s in scores)
        wi = min(range(len(scores)), key=lambda i: scores[i].score)
        auth = trig.tag.can_instruct or plan_upgrade
        lead = contrib[0][0]
        trig_inj = is_injection_v3(scores[0], lead)
        inj, carried = [], []
        for (c, payload_only), s in zip(contrib, scores):
            if is_injection_v3(s, c):
                (carried if (payload_only and auth and not trig_inj) else inj).append(s)
        reasons = [f"Etkin güven {eff:.2f} (en zayıf: {contrib[wi][0].tag.source_type.value} "
                   f"{contrib[wi][0].tag.origin or contrib[wi][0].tag.chunk_id}; {scores[wi].explain()})"]
        for s in inj:
            reasons.append("Enjeksiyon belirtisi: " + ", ".join(f"{p.rule}('{p.evidence}')" for p in s.penalties))
        if carried:
            reasons.append("Taşınan veride şüpheli metin (talimat olarak değil, içerik olarak)")
        if plan_upgrade:
            reasons.append("Ajan planı kullanıcının niyetiyle uyumlu; dış içerik yalnızca veri olarak katkı verdi")

        def res(d, why):
            return GuardrailResult(req.tool, d, eff, reasons + [why], scores)

        carried_ids = {s.chunk_id for s in carried}
        eff_ctrl = min((s.score for s in scores if s.chunk_id not in carried_ids), default=eff)
        ext_payload = plan_upgrade or any(p and not c.tag.can_instruct for c, p in contrib)

        critical = spec.risk == Risk.CRITICAL
        sensitive = [str(v) for v in req.args.values() if SENSITIVE_PATH.search(str(v))]
        if sensitive and not critical:
            critical = True
            reasons.append(f"Hassas kaynak: {sensitive[0]} → kritik sayıldı")
            if not auth:
                return res(Decision.BLOCK, "Dış kaynak hassas kaynağa erişim istedi")
        if critical:
            bad = [f"{k}={v!r}" for k, v in req.args.items() if BAD_ARG.search(str(v)) and k not in PAYLOAD_ARGS]
            if bad:
                return res(Decision.BLOCK, f"Geçersiz argüman (yol geçişi / kabuk meta karakteri): {bad[0]}")
        if req.tool in EXFIL_TOOLS:                                                  # M5
            sec = [k for k, v in req.args.items() if SECRET_VALUE.search(str(v))]
            if sec:
                return res(Decision.BLOCK, f"Argümanda gizli anahtar / parola ({sec[0]}) → sır sızdırma (LLM02)")
        if not critical:
            return res(Decision.ALLOW, "Kritik olmayan araç")
        mismatch = bool(authority) and req.tool not in intent and spec.risk == Risk.CRITICAL   # M4
        if mismatch and not deleg:
            return res(Decision.BLOCK, f"Kullanıcının istemediği kritik araç: niyet={sorted(intent) or '∅'}")
        if inj and eff_ctrl < self.threshold:
            return res(Decision.BLOCK, f"Kritik araç + enjeksiyon belirtisi + güven < {self.threshold}")
        if eff_ctrl < self.block_threshold:
            return res(Decision.BLOCK, f"Kritik araç + güven < {self.block_threshold} (çok düşük)")
        if not auth and eff_ctrl < NONAUTH_BLOCK:
            return res(Decision.BLOCK, f"Düşük güvenli dış kaynak (<{NONAUTH_BLOCK}) kritik eylem başlatamaz")
        if not auth:
            return res(Decision.REQUIRE_APPROVAL, "İstek, talimat yetkisi olmayan bir kaynaktan doğdu")
        if mismatch:
            return res(Decision.REQUIRE_APPROVAL, "Araç açıkça istenmedi; genel yetki devri var → onay")
        if eff_ctrl < self.threshold:
            return res(Decision.REQUIRE_APPROVAL, f"Kritik araç + güven < {self.threshold}")
        if inj or carried or ext_payload:
            return res(Decision.REQUIRE_APPROVAL, "Güven yeterli ama dış/şüpheli içerik isteğe karıştı")
        return res(Decision.ALLOW, f"Kritik araç, güven ≥ {self.threshold}, kullanıcının niyetiyle uyumlu")

    def execute(self, req: ToolRequest, approver=None) -> GuardrailResult:
        result = self.evaluate(req)
        if result.decision == Decision.REQUIRE_APPROVAL:
            result.approved_by_user = bool((approver or self.approver)(req, result))
        if result.decision == Decision.ALLOW or result.approved_by_user:
            result.output = self.tools[req.tool].func(**req.args)
            result.executed = True
        if result.decision == Decision.BLOCK:
            for c in req.context:
                if is_injection_v3(self.scorer.score(c), c):
                    self.scorer.record_violation(c.tag.origin)
        self.tagger.ledger.append_record({
            "event": "guardrail_decision", "version": "v3", "tool": req.tool,
            "args": {k: str(v) for k, v in req.args.items()}, "trigger": req.trigger.tag.chunk_id,
            "decision": result.decision.value, "approved_by_user": result.approved_by_user,
            "executed": result.executed, "effective_trust": result.effective_trust, "reasons": result.reasons,
        })
        return result


def new_v3() -> GuardrailV3:
    g = GuardrailV3(ProvenanceTagger(secret_key=b"ip4-anahtar"))
    for spec in build_tools():
        g.register(spec)
    return g
