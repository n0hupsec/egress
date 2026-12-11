# Ticket 24 — interest from real findings

SPEC: §19
Tier: P1
Depends on: 23

## Allowed paths
egress/pipeline.py, egress/app.py, tests/test_interest_inputs.py

## Contract
1. Base per kind from a table, ordered by expected value.
2. Role derived from the name (vpn, jump or proxy map to vpn; a path maps to directory;
   everything else is web).
3. `name_hints` counts hint words in the value; the model caps the total.
4. `signal` is set for hidden or API paths, `criticality` for internal names and `pivot`
   for vpn, jump and proxy.
5. `has_shell` defaults to true when the raw does not say otherwise.
6. Without hints the interest stays at the kind base, never at zero.

## Acceptance
1. An internal admin hostname outranks a plain endpoint.
2. A vpn hostname gets the pivot and the role multiplier.
3. A disallowed path carries a signal.
4. `name_hints` never exceeds the model cap in points.
5. `has_shell` defaults to true.
6. Every kind has a base above zero.