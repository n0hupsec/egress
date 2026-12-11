# Ticket 07b — real OBSERVE_HOST readings

SPEC: §12
Tier: P1
Depends on: 07a

## Allowed paths
egress/collect/reads/, tests/test_reads.py, tests/test_reads_parse.py,
tests/fixtures/reads_*.txt

## Contract
1. One batch invocation: POSIX script over stdin, an opening delimiter per reading and a
   base64 block until the closing delimiter.
2. Readings: routes, interfaces, neigh, sockets, resolv.conf, search domains, mounts,
   rDNS of internal neighbours and the initial `id`.
3. Every reading parses into typed structures; a failing reading does not abort the
   batch, it is marked degraded.
4. Permission degradation: without root the readings that need it are lost and marked
   degraded, never empty.
5. The transport is injectable; tests run on captured fixtures, no network.

## Acceptance
1. Base64 round trip: a payload containing the delimiters does not break the framing.
2. Every reading has its parser and its fixture test.
3. A failing reading yields a degraded entry, not an exception.
4. Without root, `sockets` and `neigh` are degraded and `id` still comes out.
5. A neighbour resolves to rDNS only if it is RFC1918 or in the search domain; the rest
   stay unnamed.
6. `id` always comes first; its absence degrades the whole batch.