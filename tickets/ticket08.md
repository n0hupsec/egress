# Ticket 08 — budget engine and PROBE actions

SPEC: §4, §15
Tier: P1
Depends on: 07b

## Allowed paths
egress/plan/budget.py, egress/plan/probe.py, data/opsec.yaml,
tests/test_budget.py, tests/test_probe.py, tests/fixtures/budget_*.yaml

## Contract
1. cloud and onprem_ngfw profiles in opsec.yaml, dated and versioned.
2. Cap per profile: 10 by default, 30 with --confirm, 6 with an unknown role, plus a
   configurable hard cap that is never exceeded.
3. At most 3 actions per burst, at least 20 s between bursts and at most 8 negatives per
   60 s window.
4. Every PROBE action declares `affects: [ids]`; without affects it is not planned.
5. Two actions giving the same information: the cheapest is kept.
6. The list is never completed for completeness: the cap stops it.
7. A high honeypot caps the budget to floor(0.6 x cap), minimum 1.
8. Reaching the cap declares the reason, never emits extra.

## Acceptance
1. cloud and onprem_ngfw give 10; --confirm gives 30; an unknown role gives 6.
2. The fourth action of a burst waits for the next one.
3. Less than 20 s since the last burst rejects the action.
4. The ninth negative within 60 s rejects the action.
5. An action without affects is refused with a reason.
6. An informative duplicate keeps the cheapest.
7. high leaves the cap at 6 over a cap of 10.
8. An exhausted cap admits no more actions.