# Ticket 20 — honeypot signals from collected data

SPEC: §21
Tier: P1
Depends on: 18

## Allowed paths
egress/infer/honeypot_signals.py, egress/app.py, tests/test_honeypot_signals.py

## Contract
1. Signals are derived from what is already collected: bodies of the visited paths,
   headers and neighbour PTR records.
2. A catch-all needs at least three identical bodies to be decisive; with two it is
   support.
3. Every signal carries an explanation and an alternative explanation.
4. They only count with `ruled_out` true, like the rest of the model.
5. Without enough data no signals are invented.
6. Signals are added to the observations before computing the level.

## Acceptance
1. Three identical bodies give a decisive executed signal.
2. Two identical bodies give support only.
3. Different bodies give no catch-all.
4. Neighbours without PTR give support; with PTR, none.
5. Every signal carries an explanation and an alternative.
6. Without pages or neighbours the list stays empty.