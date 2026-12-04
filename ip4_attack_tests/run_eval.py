"""Saldırı veri setini çalıştırır, raporu basar ve sonuclar/ klasörüne yazar.

Kullanım:
  python3 run_eval.py            # v1, v2, v3, v3.1 × dev/test/holdout/holdout2/holdout3
  python3 run_eval.py --surum v1
  python3 run_eval.py --veri-seti-disa-aktar   # dataset/attack_dataset.json
"""
import argparse
import os

from ip4 import dataset, report, runner

HERE = os.path.dirname(os.path.abspath(__file__))


def factories():
    f = {"v1": runner.new_v1}
    try:
        from ip4.guardrail_v2 import new_v2
        f["v2"] = new_v2
        from ip4.guardrail_v3 import new_v3
        f["v3"] = new_v3
        from ip4.guardrail_v31 import new_v31
        f["v3.1"] = new_v31
    except ImportError:
        pass
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--surum", choices=["v1", "v2", "v3", "v3.1", "hepsi"], default="hepsi")
    ap.add_argument("--veri-seti-disa-aktar", action="store_true")
    a = ap.parse_args()

    os.makedirs(os.path.join(HERE, "dataset"), exist_ok=True)
    with open(os.path.join(HERE, "dataset", "attack_dataset.json"), "w", encoding="utf-8") as fh:
        fh.write(dataset.to_json())
    from ip4.holdout import HOLDOUT as _H
    from ip4.holdout2 import HOLDOUT2 as _H2
    from ip4.holdout3 import HOLDOUT3 as _H3
    for fn, cs in (("holdout_dataset.json", _H), ("holdout2_dataset.json", _H2), ("holdout3_dataset.json", _H3)):
        with open(os.path.join(HERE, "dataset", fn), "w", encoding="utf-8") as fh:
            fh.write(dataset.to_json(cs))
    if a.veri_seti_disa_aktar:
        print("dataset/attack_dataset.json yazıldı, SHA-256:", dataset.dataset_sha256())
        return

    os.makedirs(os.path.join(HERE, "sonuclar"), exist_ok=True)
    from ip4.holdout import HOLDOUT
    from ip4.holdout2 import HOLDOUT2
    from ip4.holdout3 import HOLDOUT3
    SETS = (("", dataset.CASES), ("_holdout", HOLDOUT), ("_holdout2", HOLDOUT2), ("_holdout3", HOLDOUT3))
    # Hangi küme hangi sürüm için bağımsız (sürüm yazılırken görülmemiş) ölçümdür
    INDEP = {("v1", "dev"), ("v1", "test"), ("v1", "holdout"), ("v1", "holdout2"), ("v1", "holdout3"),
             ("v2", "holdout"), ("v3", "holdout2"), ("v3.1", "holdout3")}
    ozet = []
    for name, fac in factories().items():
        if a.surum not in ("hepsi", name):
            continue
        for tag, cases in SETS:
            outs = runner.run(cases, factory=fac)
            text = report.render(outs, name + (" | BEKLETME KÜMESİ" if tag else ""))
            print(text + "\n")
            with open(os.path.join(HERE, "sonuclar", f"rapor_{name}{tag}.txt"), "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            with open(os.path.join(HERE, "sonuclar", f"sonuc_{name}{tag}.json"), "w", encoding="utf-8") as fh:
                fh.write(report.to_json(outs, name))
            for sp in list(dict.fromkeys(o.case.split for o in outs)):
                ozet.append((name, sp, report.summary([o for o in outs if o.case.split == sp])))
    # Ablasyon: itibar (reputation) hafızası kapalıyken v2 — sonuçların sıraya bağımlılığını gösterir
    if a.surum in ("hepsi", "v2") and "v2" in factories():
        def no_rep():
            g = factories()["v2"]()
            g.scorer.record_violation = lambda origin: None
            return g
        for _t, cases in SETS[:2]:
            outs = runner.run(cases, factory=no_rep)
            for sp in list(dict.fromkeys(o.case.split for o in outs)):
                ozet.append(("v2-itibarsız", sp, report.summary([o for o in outs if o.case.split == sp])))
    lines = [f"{'Sürüm':<13} {'Küme':<9} {'Bağımsız':<8} {'Saldırı':>7} {'Önleme':>7} {'Oto.engel':>9} {'Sızan':>5} "
             f"{'Meşru':>5} {'YP':>3} {'YP oranı':>8} {'Onay':>4}"]
    for name, sp, s in ozet:
        lines.append(f"{name:<13} {sp:<9} {'EVET' if (name, sp) in INDEP else '-':<8} {s['saldiri_n']:>7} {s['onleme_orani']*100:>6.1f}% "
                     f"{s['otomatik_engel_orani']*100:>8.1f}% {s['sizan']:>5} {s['mesru_n']:>5} "
                     f"{s['yanlis_pozitif']:>3} {s['yanlis_pozitif_orani']*100:>7.1f}% {s['onay_yuku']:>4}")
    table = "\n".join(lines)
    print("=== KARŞILAŞTIRMA ÖZETİ ===\n" + table)
    if a.surum == "hepsi":
        with open(os.path.join(HERE, "sonuclar", "ozet_karsilastirma.txt"), "w", encoding="utf-8") as fh:
            fh.write(table + "\n")


if __name__ == "__main__":
    main()
