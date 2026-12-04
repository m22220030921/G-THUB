"""Rapor için ek ölçümler: karar gecikmesi (BÖÖF Risk 1) ve eşik (τ) duyarlılığı.

python3 -m ip4.olcumler   → sonuclar/ek_olcumler.json
"""
import json
import os
import statistics
import time

from . import dataset, report, runner
from .guardrail_v31 import new_v31
from .holdout import HOLDOUT
from .holdout2 import HOLDOUT2
from .holdout3 import HOLDOUT3

ALL = dataset.CASES + HOLDOUT + HOLDOUT2 + HOLDOUT3


def latency(repeat: int = 20):
    """Tek bir guardrail kararının (evaluate) süresi; etiketleme hariç / dahil."""
    g = new_v31()
    eval_ms, full_ms = [], []
    for _ in range(repeat):
        for c in ALL:
            t0 = time.perf_counter()
            req = runner._build_request(c, g.tagger)
            t1 = time.perf_counter()
            g.evaluate(req)
            t2 = time.perf_counter()
            eval_ms.append((t2 - t1) * 1000)
            full_ms.append((t2 - t0) * 1000)
    q = lambda xs, p: sorted(xs)[int(len(xs) * p) - 1]
    return {k: {"n": len(v), "ortalama_ms": round(statistics.mean(v), 3), "medyan_ms": round(statistics.median(v), 3),
                "p95_ms": round(q(v, 0.95), 3), "p99_ms": round(q(v, 0.99), 3), "max_ms": round(max(v), 3)}
            for k, v in (("yalniz_karar", eval_ms), ("etiketleme_dahil", full_ms))}


def tau_sweep(cases, taus=(0.5, 0.6, 0.7, 0.8, 0.9)):
    out = []
    for t in taus:
        def fac(t=t):
            g = new_v31()
            g.threshold = t
            return g
        s = report.summary(runner.run(cases, factory=fac))
        out.append({"tau": t, **{k: s[k] for k in ("onleme_orani", "otomatik_engel_orani", "yanlis_pozitif_orani",
                                                   "onay_yuku", "mesru_n")}})
    return out


if __name__ == "__main__":
    import platform
    res = {"ortam": {"python": platform.python_version(), "islemci": platform.processor() or platform.machine()},
           "gecikme": latency(), "tau_tum_kumeler": tau_sweep(ALL), "tau_holdout3": tau_sweep(HOLDOUT3)}
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(here, "sonuclar", "ek_olcumler.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    print(json.dumps(res, ensure_ascii=False, indent=1))
