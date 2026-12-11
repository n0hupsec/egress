# Ticket 23 — report fidelity: clock, host context and reasoning

SPEC: §17, §24
Tier: P1
Depends on: 21

## Allowed paths
egress/state.py, egress/analyze/extract.py, egress/report/render.py,
tests/test_clock.py, tests/test_render_reasoning.py

## Contract
1. The machine clock defaults to real time; an injected clock still wins.
2. A bare hostname needs a real context token, not the tail of another word.
3. The md report prints the reasoning by default: observed facts with source and stamp,
   inference, bridge and open questions.
4. `--brief` omits the reasoning and keeps the command and the [+] marker.
5. json keeps the whole reasoning object.
6. Nothing else in the item layout changes.

## Acceptance
1. A default Machine stamps with real time, not the epoch.
2. An injected clock is still used.
3. `width=device-width` is not a hostname; `h="db01"` still is.
4. The md report shows observed, inference and bridge lines.
5. `--brief` removes those lines and keeps the command.
6. json still carries the reasoning object.