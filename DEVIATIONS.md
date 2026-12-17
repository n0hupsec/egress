# Known deviations

Commit hashes point at the squashed commit that carries the work: the original
per-fix commits were folded into it when the history was flattened.

Ledger between SPEC/tickets and code. Every open row carries direction, file and PR.
A row leaves this file only with its test green.

A closed row added after the squash must link its test: `- <text> - `<commit>` - tests: <file>::<test>`. Rows closed in `55117e8` are grandfathered.

## Open

| # | Deviation | Source | Dir | PR |
|---|---|---|---|---|

## Closed

- Floor 3.11 untested, two PEP 701 - `55117e8`.
- `Set-Cookie` lost and split on commas - `55117e8`.
- `--budget` default 10 overriding `--confirm` - `55117e8`.
- UDP of the vpn role classed as filter and probed with TCP - `55117e8`.
- Connected subnet deciding topology A - `55117e8`.
- `refuted` not wired; V0 unreachable - `55117e8`.
- `panic()` losing traffic already sent - `55117e8`.
- Empty ARP read as unparsable - `55117e8`.
- `endswith` without a boundary, CDX `original` row, hostile `urlsplit` - `55117e8`.
- CVE scheme without ranges or a letter suffix - `55117e8`.
- Decision rows for §3, §18, §20 and §25 - `55117e8`.
- `data/` outside the package, invisible in the wheel - `55117e8`.
- `--transport fake` loading a file from `tests/` - `55117e8`.
- `https_redirect_absent` evaluated on the already followed response - `55117e8`.
- `ssrf_param` confirming on reflection - `55117e8`.
- Routes landing on another host confirming - `55117e8`.
- `catch_all` with a fixed threshold of 3 - `55117e8`.
- `getent hosts` as reachability - `55117e8`.
- Spanish labels in `resolve.py` - `55117e8`.
- `introduced` without telling backports apart - `55117e8`.
- `js_endpoint` catching regex literals, ports and fake hosts - `55117e8`.
- Foreign host dropped wholesale, losing real APIs - `55117e8`.
- Prefix filter dropping real endpoints such as `/users` - `55117e8`.
- Bare route fragments instead of the whole URL - `55117e8`.
- The profile burst cutting the route probe short - `55117e8`.
- 401 and 403 discarding the route instead of confirming it - `55117e8`.
- 16 and 17 character identifiers counted as secrets - `55117e8`.
- Engagement scope undeclared: `--scope` with hosts, suffixes and CIDR, nothing outside is touched - `55117e8`.
- The DMZ to internal crossing was not measured: `--listen` with a token and a callback - `55117e8`.
- DMZ to APP unmeasured: `--internal` publishes the timings against an internal host and a dead address - `55117e8`.
- The honeypot could never reach high: three producers score 3+1+1 against a threshold of 6 - `55117e8`.
- `_green_eligible` read an item key the pipeline never wrote, so the rule was inert - `55117e8`.
- `--all` is a no-op while the curated unknown list holds exactly UNKNOWN_COUNT ports - `55117e8`.
- `--syn` labelled the plan but emitted no raw packet - `55117e8`.
- verify.ps1 checked its integrity anchors inside its own array and froze SPEC against main - `55117e8`.
- The runtime image shipped pytest and curl it never uses - `55117e8`.
- opsec.yaml carried default_profile and hard_cap that nothing read - `55117e8`.
- THIRD-PARTY.md described an optional module as a binary, in Spanish - `55117e8`.
- The local agent config lived in the repository - `55117e8`.
- The thin-main warning read budget counters the machine does not keep - `55117e8`.
- The interest inputs never carried path_depth, so deep paths never scored - `55117e8`.
- Route refutations looked the observation up by id instead of by position - `55117e8`.
- The CVE table went empty when the package was imported from a wheel: the resource was turned into a path - `55117e8`.
- The bound HTTPS connection wrapped with the proxy host as SNI under a tunnel - `55117e8`.
- doctor imported a module the code never uses and created the artifacts directory as a side effect - `55117e8`.
- The runtime guard had no coverage because conftest stubs reality for the whole suite - `55117e8`.

## False positives
- The interest inputs omit intel, external, blast_radius and honeypot: those are set by the run, not by the finding.
- `POSTURE_BUDGET` ignores `--budget`: the directed posture checks keep their own two packets, like the gambles (SPEC 14).

- `_interest` does not discard `target`: it applies it.
- `raw_hypotheses` dedupes by value: by id.
- `src` is always the root: `leaks`, `posture` and `cve` use `page.url`.
- `catch_all` inverts the criterion: it tells a router fallback from a catch-all.
- `order.py` sorts by port number: no, lexicographic.
- `Machine.admitted` is never incremented: it is assigned in `app.py:568`.
