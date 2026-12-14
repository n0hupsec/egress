# Ticket 07a - CLI skeleton, header and wiring, fake transport

SPEC: §3, §4, §5.x, §6, §16, §20, §23, §24
Tier: P1
Depends on: 01a, 02, 05a, 05b, 06
Blocks: 07b

## Goal
The binary accepts a URL and emits a full report without touching the network. The state
machine stops being a library nobody calls.

## Allowed paths
egress/cli.py, egress/app.py, egress/report/header.py, egress/report/render.py,
tests/test_cli_e2e.py, tests/test_header.py,
tests/fixtures/e2e_transport.py, tests/fixtures/e2e_observations.json

## Contract
1. argparse with a positional URL; --confirm, --force, --all, --brief, --format {md,json}
   (md), --no-color, --budget N (10), --profile {cloud,onprem_ngfw} (onprem_ngfw),
   --transport {fake,real} (fake), --engagement.
2. main(argv) -> int. No print: render and a single sys.stdout.write.
3. --confirm, --force and --budget go to Machine. --profile, --engagement and --brief are
   only passed to the report.
4. The URL must start with http:// or https://; otherwise, usage (2).
5. run(url, *, machine, transport, fmt, color, brief, engagement) walks the states.
6. Transport with resolve(url)->str and analyze(url, ip)->list[dict]. The fake returns a
   fixed IP plus four observations: one direct decisive, two supporting, one heuristic.
7. One Hypothesis per row, then validate, order, partition and render, in that order.
8. The report comes out without --confirm; report-only is the default.
9. header.build_header(machine, target, ip, topology, honeypot, engagement) -> dict with
   every field of §24, including the two notices of §3 and the forensic estimate
   (packets/budget < 0.05 => "<5%", < 0.10 => "<10%", otherwise ">=10%").
10. render(..., brief=..., header=...) paints the header and, with brief, omits the
    reasoning and the assumptions.
11. EgressError is mapped by §5.x; stderr one line; stdout only the report.
12. No network and no sleep; root, iface and route come from the conftest stub.

## Acceptance
1. Default run: exit 0, header with the §24 fields, MAIN and CANDIDATES.
2. The item with a direct observation is green with [+]; the heuristic one sits in
   CANDIDATES with why_unverified and promote_if.
3. --format json parses, carries the header and keeps both candidate fields.
4. --brief omits the hypothesis line and keeps the command.
5. --no-color without ESC and with [+].
6. --budget 0 --confirm exits 0 and emits a report.
7. A URL without a scheme, and --format xml, exit with 2.
8. Every forced code 3-8: exact exit, one-line stderr, no traceback on stdout.
9. --format json with E_NO_ROUTE: exit 4, empty stdout.
10. --help exits 0 with no report.
11. grep for "print(" in cli.py returns 0.
12. Header with MAIN 3 of 10: "low-confidence run" appears. With MAIN 2 and one
    candidate: "main list thin" appears.

## Out of scope
Real transport, readings, budget accounting, profile behaviour, --all beyond passing it,
packaging.

## Notes
--all is accepted and ignored with one line in the docstring.
