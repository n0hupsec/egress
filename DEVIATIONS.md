# Known deviations

Ledger between SPEC/tickets and code. Every open row carries direction, file and PR.
A row leaves this file only with its test green.

## Open

| # | Deviation | Source | Dir | PR |
|---|---|---|---|---|

## Closed

- Floor 3.11 untested, two PEP 701 - `79e6c6a`.
- `Set-Cookie` lost and split on commas - `79e6c6a`.
- `--budget` default 10 overriding `--confirm` - `79e6c6a`.
- UDP of the vpn role classed as filter and probed with TCP - `79e6c6a`.
- Connected subnet deciding topology A - `79e6c6a`.
- `refuted` not wired; V0 unreachable - `79e6c6a`.
- `panic()` losing traffic already sent - `79e6c6a`.
- Empty ARP read as unparsable - `79e6c6a`.
- `endswith` without a boundary, CDX `original` row, hostile `urlsplit` - `79e6c6a`.
- CVE scheme without ranges or a letter suffix - `79e6c6a`.
- Decision rows for §3, §18, §20 and §25 - `47a3eeb`.
- `data/` outside the package, invisible in the wheel - `79e6c6a`.
- `--transport fake` loading a file from `tests/` - `4839ec1`.
- `https_redirect_absent` evaluated on the already followed response - `356011b`.
- `ssrf_param` confirming on reflection - `356011b`.
- Routes landing on another host confirming - `f64f64b`.
- `catch_all` with a fixed threshold of 3 - `322e0e5`.
- `getent hosts` as reachability - `322e0e5`.
- Spanish labels in `resolve.py` - `322e0e5`.
- `introduced` without telling backports apart - `322e0e5`.
- `js_endpoint` catching regex literals, ports and fake hosts - `4bc1fc5`.
- Foreign host dropped wholesale, losing real APIs - `4bc1fc5`.
- Prefix filter dropping real endpoints such as `/users` - `4bc1fc5`.
- Bare route fragments instead of the whole URL - `4bc1fc5`.
- The profile burst cutting the route probe short - `9ac7f43`.
- 401 and 403 discarding the route instead of confirming it - `9ac7f43`.
- 16 and 17 character identifiers counted as secrets - `217ad6c`.
- Engagement scope undeclared: `--scope` with hosts, suffixes and CIDR, nothing outside is touched - `ab8011d`.
- The DMZ to internal crossing was not measured: `--listen` with a token and a callback - `39777ca`.
- DMZ to APP unmeasured: `--internal` publishes the timings against an internal host and a dead address - `d18d49f`.
- The honeypot could never reach high: three producers score 3+1+1 against a threshold of 6 - `93980d1`.
- `_green_eligible` read an item key the pipeline never wrote, so the rule was inert - `93980d1`.
- `--all` is a no-op while the curated unknown list holds exactly UNKNOWN_COUNT ports - `93980d1`.
- `--syn` labelled the plan but emitted no raw packet - `93980d1`.
- verify.ps1 checked its integrity anchors inside its own array and froze SPEC against main - `93980d1`.
- The runtime image shipped pytest and curl it never uses - `93980d1`.
- opsec.yaml carried default_profile and hard_cap that nothing read - `93980d1`.
- THIRD-PARTY.md described an optional module as a binary, in Spanish - `93980d1`.
- The local agent config lived in the repository - `2e38d18`.
- The thin-main warning read budget counters the machine does not keep - `296d897`.
- The interest inputs never carried path_depth, so deep paths never scored - `c692bc7`.
- Route refutations looked the observation up by id instead of by position - `c692bc7`.
- The CVE table went empty when the package was imported from a wheel: the resource was turned into a path - `6a0c4b5`.
- The bound HTTPS connection wrapped with the proxy host as SNI under a tunnel - `50579ba`.
- doctor imported a module the code never uses and created the artifacts directory as a side effect - `50579ba`.
- The runtime guard had no coverage because conftest stubs reality for the whole suite - `50579ba`.

## False positives
- The interest inputs omit intel, external, blast_radius and honeypot: those are set by the run, not by the finding.
- `POSTURE_BUDGET` ignores `--budget`: the directed posture checks keep their own two packets, like the gambles (SPEC 14).

- `_interest` does not discard `target`: it applies it.
- `raw_hypotheses` dedupes by value: by id.
- `src` is always the root: `leaks`, `posture` and `cve` use `page.url`.
- `catch_all` inverts the criterion: it tells a router fallback from a catch-all.
- `order.py` sorts by port number: no, lexicographic.
- `Machine.admitted` is never incremented: it is assigned in `app.py:568`.
