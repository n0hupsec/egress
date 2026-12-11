# Ticket 19 — passive sources inside RECON_EXT

SPEC: §7
Tier: P1
Depends on: 17

## Allowed paths
egress/pipeline.py, egress/app.py, tests/test_pipeline_sources.py

## Contract
1. RECON_EXT launches the passive sources before the visitor and at no packet cost.
2. The executor is injectable from app.run; without it the tools stay degraded.
3. Harvested internal hostnames enter as class A hypotheses.
4. A failing source does not break the run.
5. The visitor stays capped at two requests and runs afterwards.
6. Without a sources transport the behaviour does not change.

## Acceptance
1. Sources are called before the visitor.
2. Without an executor the tools stay degraded and do not raise.
3. A harvested internal hostname produces an A hypothesis.
4. A failing source does not prevent the rest.
5. The visitor does not exceed two requests.
6. Without a sources transport there are no extra calls.