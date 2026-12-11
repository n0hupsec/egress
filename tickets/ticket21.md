# Ticket 21 — populated reasoning

SPEC: §17
Tier: P2
Depends on: 20

## Allowed paths
egress/app.py, tests/test_reasoning.py

## Contract
1. Inference comes from the raw; without it a default one based on the kind is used, at
   most two entries.
2. If there is inference, `bridging_assumption` is mandatory; without it a default bridge
   is used.
3. `what_would_change_it` carries non-empty `downgrade` and `upgrade`.
4. `open_questions` comes from the raw or from one default question.
5. `observed` stays a fact only, with source and timestamp.
6. Every generated hypothesis passes validation.

## Acceptance
1. Every generated hypothesis carries non-empty inference.
2. Inference never exceeds two entries.
3. Every inference comes with a bridge.
4. `downgrade` and `upgrade` are never left empty.
5. There is always at least one open question.
6. Validation accepts every generated hypothesis.