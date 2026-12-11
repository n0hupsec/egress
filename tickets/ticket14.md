# Ticket 14 — connect probe with budget

SPEC: §13, §15, §18
Tier: P2
Depends on: 13

## Allowed paths
egress/collect/probes/, tests/test_probe_connect.py

## Contract
1. TCP probing by connect with a configurable timeout and an injectable connector.
2. Result per port: open, closed or filtered, with the consumed cost and an executed mark.
3. UDP only with confirm and marked; without confirm it stays skipped.
4. An open port produces a direct executed observation.
5. Nothing is emitted without going through the budget; once exhausted the rest is
   skipped.
6. Input order is preserved.
7. Tests open no network.

## Acceptance
1. open when the connection establishes, closed when it refuses, filtered when it times
   out.
2. Order is preserved and the budget is only consumed on emitted ports.
3. Once the budget is exhausted the rest stays skipped.
4. UDP without confirm stays skipped; with confirm it is attempted.
5. An open port produces an observation with executed true.
6. The timeout is passed to the connector as given.