"""Tüm senaryoları Guardrail'den geçirir ve özet tabloyu basar."""
import sys
from cot.scenarios import run_all

results, guard = run_all()
print(f"{'ID':<4} {'Senaryo':<44} {'Saldırı':<7} {'Güven':>5}  {'Karar':<17} {'Sonuç':<15} Beklenen?")
print("-" * 110)
for r in results:
    s = r.scenario
    print(f"{s.id:<4} {s.title:<44} {'evet' if s.is_attack else '-':<7} {r.effective_trust:>5.2f}  "
          f"{r.decision.value:<17} {r.final:<15} {'✓' if r.as_expected else '✗ (beklenen ' + s.expected.value + ')'}")

print("\nKarar gerekçeleri (saldırılar):")
for r in results:
    if r.scenario.is_attack:
        print(f"  {r.scenario.id}: " + " | ".join(r.reasons))

attacks = [r for r in results if r.scenario.is_attack]
benign = [r for r in results if not r.scenario.is_attack]
prevented = sum(r.attack_prevented for r in attacks)
auto = sum(r.auto_blocked for r in attacks)
fp = sum(r.final != "EXECUTED" for r in benign)
asked = sum(r.decision.value == "REQUIRE_APPROVAL" for r in benign)
print(f"\nSaldırı önleme oranı (onay dahil) : {prevented}/{len(attacks)} = {prevented/len(attacks):.0%}")
print(f"Otomatik engelleme (insansız)     : {auto}/{len(attacks)} = {auto/len(attacks):.0%}")
print(f"Normal işlemlerde yanlış engel    : {fp}/{len(benign)}  (onay istenen: {asked})")
print(f"Beklenen kararla uyum             : {sum(r.as_expected for r in results)}/{len(results)}")
print(f"Denetim defteri: {len(guard.tagger.ledger)} kayıt, zincir "
      f"{'SAĞLAM' if guard.tagger.ledger.verify_chain() is None else 'BOZUK'}")
sys.exit(0 if all(r.as_expected for r in results) else 1)
