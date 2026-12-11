# Ticket 17 — passive external sources

SPEC: §7, §9
Tier: P1
Depends on: 10

## Allowed paths
egress/collect/sources.py, tests/test_sources.py, tests/fixtures/sources_*.json,
tests/fixtures/sources_*.txt

## Contract
1. Every passive source is a function with an injectable transport: crt.sh, Wayback/CDX
   and GitHub by domain.
2. gau and waybackurls are invoked through an injectable executor; their absence degrades
   the source without breaking the rest.
3. Every URL and host is normalised and deduplicated by host and path.
4. Passive sources consume no packets.
5. A failing source is noted with its reason and does not abort the others.
6. What is harvested goes through the §9 hardening before becoming a finding.

## Acceptance
1. Every source parses its fixture and returns hostnames and paths.
2. URLs are deduplicated by host and path.
3. A failing source is noted and the others continue.
4. Without gau or waybackurls the source degrades and does not raise.
5. No source increments the packet counter.
6. A public hostname is discarded by the hardening; an internal one passes.