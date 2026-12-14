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

## False positives

- `_interest` does not discard `target`: it applies it.
- `raw_hypotheses` dedupes by value: by id.
- `src` is always the root: `leaks`, `posture` and `cve` use `page.url`.
- `catch_all` inverts the criterion: it tells a router fallback from a catch-all.
- `order.py` sorts by port number: no, lexicographic.
- `Machine.admitted` is never incremented: it is assigned in `app.py:568`.
