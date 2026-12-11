# Ticket 13 — orchestration from real sources

SPEC: §6, §7, §8, §10, §13, §14, §15, §22
Tier: P1
Depends on: 10, 11, 12

## Allowed paths
egress/collect/dns.py, egress/pipeline.py, egress/app.py, tests/test_pipeline.py,
tests/test_dns.py

## Contract
1. `egress/collect/dns.py` resolves the target host with an injectable resolver; no
   address is an unclassified failure.
2. `egress/pipeline.py` chains RECON_EXT (visitor), ANALYZE (extractors and XSS), RESOLVE
   (header, favicon and host class signals) and CLASSIFY, and returns typed findings.
3. Every finding becomes a §16 hypothesis with command, safe_check, refuted_by and
   evidence, with its A or B class.
4. `app.run` uses the pipeline when the transport implements `__call__` and keeps the
   dict path for the test double, so the existing suite keeps working.
5. PLAN builds the role port list and adds the profile gambles; actions carry `affects`
   and go through the budget.
6. A fake transport opens no network.

## Acceptance
1. The injected resolver is called once and returns the IP.
2. Without an address the pipeline fails with an unclassified error.
3. Every finding produces a hypothesis with command and evidence.
4. An internal hostname produces class A; an endpoint produces class B.
5. PLAN includes ports and gambles with affects and respects the budget.
6. The legacy dict path still works.
7. No test opens the network.