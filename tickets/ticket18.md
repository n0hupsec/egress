# Ticket 18 — readings and rDNS in OBSERVE_HOST

SPEC: §12
Tier: P2
Depends on: 07b, 13

## Allowed paths
egress/app.py, tests/test_app_rdns.py

## Contract
1. OBSERVE_HOST runs the readings batch only when a readings transport is given.
2. The batch is requested with privileges according to `is_root`.
3. Only internal neighbours (RFC1918, link-local or search domain) are resolved.
4. A resolved name enters as a class A hypothesis with its command.
5. A resolution failure leaves the neighbour unnamed and does not break the run.
6. Without readings the current behaviour does not change.

## Acceptance
1. Without a readings transport the batch does not run.
2. With a transport the batch is requested exactly once.
3. A resolved private neighbour produces an A hypothesis.
4. A public neighbour produces no hypothesis.
5. A failing resolver leaves the neighbour unnamed.
6. The batch is requested with privileges equal to `is_root`.