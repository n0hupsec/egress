# Ticket 15 — real probe in the PROBE stage

SPEC: §13, §15, §18
Tier: P2
Depends on: 14

## Allowed paths
egress/app.py, tests/test_app_probe.py

## Contract
1. PROBE only runs with --confirm; without confirm the state goes straight to SELECT.
2. The probe budget is built from the profile and the current balance; every emitted port
   consumes it and it never drops below zero.
3. An open port marks `executed` on the first evidence of every affected hypothesis.
4. A closed port marks nothing.
5. An unaffected hypothesis is left untouched.
6. The clock is the machine's, never the system's.

## Acceptance
1. Without confirm there is no probing and SELECT is reached.
2. With confirm it probes and the balance drops exactly by what was emitted.
3. An open port leaves `executed` true on the affected evidence.
4. A closed port leaves `executed` false.
5. A hypothesis outside `affects` is untouched.
6. The balance never goes negative.