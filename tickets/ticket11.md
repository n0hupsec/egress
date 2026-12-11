# Ticket 11 — ports by role and the gamble set

SPEC: §13, §14
Tier: P1
Depends on: 10

## Allowed paths
egress/plan/ports.py, egress/plan/gambles.py, data/ports_by_role.yaml,
tests/test_ports.py, tests/test_gambles.py

## Contract
1. `data/ports_by_role.yaml` is curated, dated and versioned.
2. The role selects the list; interest orders it inside its class.
3. Class order: gates, then services that filter without auth, then trivial web, and UDP
   last, which also only enters with --confirm.
4. An already open port costs 0 and comes first.
5. An unknown role returns 6 ports and uses the unknown list.
6. --syn marks the method; --connect by default.
7. Gambles: /.git/HEAD, /.env and backup.zip; gamble_budget 3 on onprem_ngfw and 0 on
   cloud; high interest, low blast and outside the port list accounting.

## Acceptance
1. Every role returns exactly its list from the file.
2. unknown returns 6 and they are the unknown ones.
3. An already open port moves first with cost 0.
4. UDP goes last and disappears without --confirm.
5. A gate comes before a service and a service before web.
6. --syn leaves the method as syn; without it, connect.
7. There are 3 gambles on onprem_ngfw and 0 on cloud.
8. Gambles declare that they do not consume port budget.