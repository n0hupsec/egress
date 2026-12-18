# egress — SPEC
version: 3.14
frozen: 2026-12-16
hash: 60e99206a282bc8d2cd03d11a0479f459700301359b8fab9c657a7e4b640b62b

## §1 Purpose
Python CLI for black-box audits over a DMZ. Input: ONE URL. Output: two ordered, grounded
and falsifiable lists of crossing hypotheses towards the internal network, tested
afterwards by a human, isolated, from a lab. The tool advises; it never exploits.

## §2 Non-goals
No authentication attempts. No exploitation. No tunnel. No persistence on the target. No
shell staging in v1. No dashboard. No bundled binaries. No multi-host. No Windows as the audit host. No
range sweeps. No full nuclei. No brute force.

## §3 Quality bar (non-negotiable)
- Every MAIN element has >=1 direct observation and no undiscarded alternative.
- Heuristic-only evidence in MAIN is a validation error.
- Every MAIN element is executed with a command, from another environment.
- An authentication wall (401 or 403) is an observation but not a confirmation: the row stays a candidate.
- Two independent confidence warnings:
  - "main list thin, review candidates" if MAIN < 3 and candidates exist (§23).
  - "low-confidence run" if MAIN / total < 0.3 with total > 0.
- CANDIDATES do not count for coverage. Judged by MAIN precision, not by length.
## §4 Efficiency bar
- No packet without a decision it can change. Every PROBE action declares
  `affects: [ids]`; without affects it is not planned.
- If two actions give the same information, the cheapest is kept.
- ~70% of the value is in RECON_EXT and offline ANALYZE. Probing confirms, it does not
  discover.

## §5 Runtime
No root and no local route are required, and no stage reads the auditor host.
Target: the host resolved from the URL. Artefacts in a 0750 directory.

The auditor runs from outside the DMZ, normally from the internet, on any host that
resolves the target: one URL and nothing else. That position is the product: the edge is
the only thing it sees, so every hypothesis comes from what the edge itself publishes.
Nothing about the auditor's own network can become evidence. No sensor, no agent, no
credentials.

## §5.x Exit code mapping
| class                | exit | meaning                                      |
| (none)               | 0    | success; only if a report was emitted, or with --help |
| E_GENERIC / no row   | 1    | unclassified error                           |
| (usage)              | 2    | usage: argparse, URL scheme, --format        |
| E_NOT_ROOT           | 3    | retired: root is never required              |
| E_NO_ROUTE           | 4    | retired: no local route is ever needed       |
| E_SELECT_EMPTY       | 5    | SELECT without viable items and without --force |
| E_NO_REPORT          | 6    | EXIT without a report                        |
| E_PARTITION          | 7    | invalid partition                            |
| E_OBSERVE_WINDOW     | 8    | retired: there is no observe window          |
| (reserved)           | 9-63 | future                                       |
| (reserved)           | 64+  | local extension by the auditor               |
Rules: codes are stable, never renumbered or reused; 0 requires a report except with
--help; 2 belongs to argparse and is not intercepted, so a script can tell usage from
environment; the report goes to stdout and only the report, the error to stderr in one
line, without tracebacks; adding a subclass forces adding its row; the retired codes 3, 4 and 8
are neither reused nor renumbered.

## §6 State machine
INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> ANALYZE -> PLAN -> PROBE -> SELECT ->
REPORT -> EXIT
Guards: SELECT with zero viable items and no --force => E_SELECT_EMPTY. EXIT without a
report => E_NO_REPORT. panic() from any state reverts and closes. Report-only by
default; --confirm enables PROBE. No stage reads the auditor host.

## §7 RECON_EXT (0-6 packets)
Zero packets: crt.sh API, DNS A/AAAA, Wayback/CDX, gau, waybackurls, GitHub by domain.
As a visitor (at most 4 of these; a known static asset is preferred over the root):
robots.txt
(capturing Disallow), sitemap.xml, security.txt, humans.txt, /.well-known/, favicon hash,
404 page, TLS chain, headers.
Redirects are followed. A redirect to a local host (private, unqualified or a private
suffix) is followed and analyzed with its own source; a redirect to a public host is out
of scope and not probed, but the target is kept as a redirect_target finding: the edge
handing over to another origin is what the run is looking for.
A static is read only for what it declares: Disallow routes, loc entries and security.txt
URLs. A Content-Type and a shape gate decide whether the body is the format it claims, so a
page that merely mentions Policy: is not read as security.txt.
A sitemapindex is followed one level and the child sitemap takes one of the four static
slots. Past 200 loc entries the list is cut and the degradation is noted.
A same-host absolute URL is an entry only when it looks like a route; a page path is not.
A declared route carries the static that declared it and weighs below a called route.

## §8 ANALYZE (offline, zero packets)
Only over cached content (HTML/JS, robots.txt, sitemap.xml, security.txt, and the bodies of routes confirmed during PROBE: 200 unlike the baseline, or 401): internal and staging hostnames, API bases, endpoint routes,
sourceMappingURL and source maps, HTML comments and pending markers with routes, candidate
secrets, TXT verification tokens, SPF includes, Disallow routes, sitemap loc entries and the RFC 9116 URL fields (Canonical, Policy, Encryption, Acknowledgments, Hiring).
A sitemap index is followed one level. Both bodies are read only from their own page and
only when the body carries the shape of the format; the first 200 loc entries are read and
the rest dropped. Both arrive as js_endpoint with the static as source.
Kinds: js_endpoint, api_base, html_comment, sourcemap, secret_candidate, txt_token,
spf_include, disallowed_path, admin_panel, injectable_param, and the passive leaks csp_host, cors_origin, cookie_domain,
proxy_header, preconnect, form_action, redirect_target, security_header_absent, and the
posture gaps cookie_flag_absent, version_disclosure, sri_absent, mixed_content. The
directed pair https_redirect_absent and ssrf_param costs one request each and only runs with
PROBE: the first holds when the http URL answers without a redirect, the second when the
server fetches a URL handed to it in a parameter.
known_cve matches a disclosed version against data/cves.json, curated, dated and versioned,
and offline: no lookup leaves the box.
The exposure kinds default_page, verbose_error and auth_challenge read the shipped page, the
stack trace and the credential scheme the edge asks for.
Everything feeds interest and open_questions. Leak kinds read headers and markup already
fetched: they cost zero packets.

## §9 Source hardening
secret_candidate: known prefix (AKIA, sk_, ghp_, AIza) OR high entropy, AND a context token
(api|token|key|secret), AND not a placeholder (xxx, your_key, changeme, example). Public keys (Turnstile 0x4AAAAA, Stripe pk_live_/pk_test_) are never candidates.
js_endpoint: well-formed route/host AND not a library route (node_modules, polyfill,
cdn.jsdelivr, webpack). HTML anchors (<a href>) are navigation, not endpoints: the body
is scanned with the anchor elements blanked, so a menu link is never a js_endpoint.
A path on the target's own origin (host and port) is an endpoint only when it is API-shaped,
a single-segment route, or a file that is not a page; deeper navigation paths are not endpoints.
internal_hostname: no dot, or .local/.corp/.lan, or RFC1918, or a discovered sibling
domain. A reserved suffix (.test, .example, .invalid) counts only with host context: a URL, host:/server:, a slash or a port; re.test() and form.invalid are not hosts. A quoted JSON key (host, hostname, server, upstream, backend) before a bare name counts as host context; a bare name is not. An api_base segment must end at a slash, so /api-fetch is not an API base.
admin_panel: a curated administration path (admin, administrator, manager, phpmyadmin,
adminer, pma, console, wp-admin), reported as an absolute URL on the target origin.
injectable_param: a form action with at least one named input, or a URL literal carrying
a query parameter. It is a candidate for manual testing: no payload is ever sent.
name_hint or rDNS alone never promote. Banner or version alone never promote without a
configuration signature.
## §10 RESOLVE
Scores origin signals (certificate SAN on the IP, open non-CDN ports, unproxied AAAA, a direct datacenter PTR)
against edge signals (CDN ASN from a curated range table, cf-ray/x-akamai/x-cache, a CDN PTR).
Probability with evidence per signal. Edge only => it is declared and the search for the
origin becomes its own set of hypotheses.

## §11 CLASSIFY
Each finding maps to a class by its kind: A for internal_hostname and staging_hostname (a
name the target itself published that points inside), B for every other kind in the
KIND_MAP table (js_endpoint, api_base, admin_panel, injectable_param, static_asset,
secret_candidate, sourcemap, disallowed_path, html_comment, txt_token, spf_include,
xss_indicated, csp_host, cors_origin, cookie_domain, proxy_header, preconnect,
form_action, redirect_target, security_header_absent, cookie_flag_absent,
version_disclosure, sri_absent, mixed_content, https_redirect_absent, ssrf_param,
known_cve, default_page, verbose_error, auth_challenge). A finding whose kind is not in
the table is dropped. The header publishes the exposure verdict from RESOLVE, not from
CLASSIFY; unknown is the normal verdict for an internet run and not a failure.
Re-evaluated after the directed phase; a contradiction drops to unknown.

## §12 OBSERVE_HOST (retired)
Retired. The auditor never reads its own host, so there is no batch, no neighbour and
no A signal derived from it. The number is kept so the sections after it do not move.

## §13 Port list by role
`data/ports_by_role.yaml`, curated, dated, versioned. The role selects, interest orders.
web 443/80/8443/8080/8000. mail 25/587/465/993. mgmt 22/3389/5985/623u/161u. file
445/2049/21. db 6379/9200/3306/5432/1433. vpn 1194u/500u/4500u. unknown
22/443/80/445/3389/8080. dmz 176 entries, curated: the --scanports sweep, never
part of the default plan.
Gates first, then services that filter without auth, then trivial web, UDP last (only with
--confirm). Already open ports: cost 0 and first position. Role unknown => 6 ports. The method is always connect.

## §14 Betting set
/.git/HEAD, /.env, backup.zip, /actuator/env, /v2/api-docs. gamble_budget: 5 on onprem_ngfw,
0 on cloud. High interest, low blast, outside the port list computation.

## §15 Budget
opsec.yaml, profiles cloud|onprem_ngfw. 10 packets by default, 30 with --confirm, 6 with an
unknown role. Max 3 per burst, min 20 s between bursts, max 8 negatives per 60 s window.
Configurable hard cap. The list is never completed for completeness.
Two noise modes: quiet leaves the run passive, the visitor only, no PROBE at all; normal
applies the budget. The mode is published in the header. Quiet is not a budget of zero:
it is a contract that no port and no route is touched.
The two directed posture checks carry their own budget of two, outside the port budget, so a
long route queue cannot starve them.
Pacing is part of the budget: directed and passive traffic waits a random point inside a
window, never a fixed interval. Defaults are 0.15-0.75 s between directed requests and
0.02-0.15 s between passive assets; --jitter takes S or A-B and 0 turns it off. A fixture
transport is never paced, because there is no wire to shape.

## §16 Hypothesis object
id, class, source, declared (the static that declared it, empty when called), target, proto, role, evidence[] (>=1, each entry {id, kind §8, weight
decisive|supporting|exact, ruled_out, executed, source, source_strength, basis, signal}),
hypothesis, assumptions[], refuted_by, safe_check, command, needs_env, lab_setup (if !=
direct), p{via,service,cred} (display, heuristic), confidence, veracity, interest, cost{},
blast_radius, requires[], order, status, reasoning, tier (main|candidate), why_unverified
(candidate only), promote_if (candidate only).
Rejected without refuted_by, safe_check, command or evidence.

## §17 Reasoning
observed[] (facts, max 5, with src and timestamp), inference[] (max 2), bridging_assumption,
bridge_strength, what_would_change_it{downgrade,upgrade}, open_questions[].
Rejected if observed contains interpretation or if inference has no bridging_assumption.

## §18 Veracity (existence only; signal does NOT influence)
decisive=3, supporting=1, exact match=5, only with ruled_out:true.
0 + executed decisive => none. 0 + not executed => unknown. 1-2 => V1. 3-5 => V2.
>=6 => V3. V4 only the auditor. A refuted hypothesis is V0 and leaves both lists; its trace stays in the degraded list. Caps: inference only => V2; single weak source => V1;
unconfirmed requires => V2; refuted => V0. Decays one level per window; observed_at is
stored and age is shown. The entries are stored.
## §19 Interest (derived, read-only)
base(port) x role_mult (jump/proxy/vpn 1.5, directory 1.6, web 1.0, printer/IoT 0.6)
+ name_hint (+15 each, cap +25) + signal (+20 preauth, otherwise +10, an external origin carries none) + pivot (+15)
+ criticality (+15) + intel_from_analyze (+5..+25) - blast(-10)
+ path_depth (+2 each, cap +8) + occurrences-1 (+2 each, cap +8)
- external_origin(-25: the URL host is not the target host, and that host is known)
- honeypot(-20 high / -10 medium) - reach(-10 without shell). Clamp 0-100. Static assets carry base 8.
Without a direct observation the score is compressed above a knee of 30 towards 74, keeping
its order and never reaching the cap. With one, the raw score stands, capped at 100. Veracity
is the gate; interest does not exceed it.

## §20 Order (lexicographic)
requires satisfied -> veracity -> interest -> p.via -> p.service -> p.cred.
blast_radius high last. V0 sorts below unknown. A total tie is broken by id.
Run cap per class: run_max(k) = ceil(n_k / (n_others + 1)), with n_k the number of elements
of class k and n_others that of the rest. Applied after ordering, keeping the relative
order inside the class. Stable and idempotent. With a single class there is no effective
cap. It replaces the earlier "max two consecutive" rule.

## §21 Honeypot (ONLY the resolved DMZ host; never subdomains)
risk + verification. Decisive only over the chosen target: catch-all 200 (3 onprem
routes, 1 cloud, comparing body hash). Support: no ETag/Last-Modified, internal names
that do not resolve from outside.
Every signal carries an alternative explanation and counts only with ruled_out:true.
Arithmetic: decisive=3, supporting=1, exact=5; high requires >=5 points and at least one
executed decisive signal; medium >=3; low otherwise. Without executed decisive signals
=> unknown, never none. high caps the crossing at V2, p x0.6, caps the budget. Never
suppresses.

## §22 XSS (static, cached HTML/JS)
login_panel / login_panel_xss_candidate / login_panel_xss_indicated (reflected parameter
without escaping, value in a JS string or innerHTML, document.write with location.hash,
missing CSP, autocomplete on the password). Only "indicated" is green. "Verified" only the
auditor.

## §23 Two-list output
MAIN and CANDIDATES per §3. Candidates carry why_unverified and promote_if, no colour,
ordered by interest. Cap 40 MAIN / 60 CANDIDATES; truncation is declared.
MAIN < 3 with non-empty candidates => "main list thin, review candidates".

## §24 Format
English. Reasoning visible by default; --brief collapses reasoning and assumptions, never
the command nor the [+] mark.
Mandatory header in md and json: the build that produced the report and the schema it follows, target with resolved IP, profile, the client signature
and the TLS policy applied, emitted packets, the budget the estimate is measured against and the packets actually spent, the forensic trail estimate of the directed
phase, whether the target blocked the run, the exposure verdict, honeypot level, timestamp, engagement if any, the passive and
directed request counts, the hosts contacted and the resulting footprint line, and the
applicable confidence warnings.
Green ONLY in MAIN with a direct observation, no high honeypot, and (preauth or interest
>=70), always with [+].
--format json|md. --no-color. --engagement <ref> optional.
The command goes in a four-space code block, preceded by a blank line and with a "$ "
prefix; the consumer strips it when copying.
## §25 Non-functional
Unit tests over captured fixtures, without network. Opt-in integration. THIRD-PARTY.md with
binaries and licences. doctor verifies binaries, declared dependencies and the degradation matrix. httpx
is named in the design and unused in v1. GPL-3.0-or-later. No unjustified Python
dependencies.

## §26 Structure
egress/{cli.py,__main__.py,app.py,pipeline.py,doctor.py,state.py,guards.py,errors.py,model/,
collect/,analyze/,infer/,plan/,report/}, egress/data/, tests/fixtures/, dev/, reports/

## §27 Immutability
SPEC.md is frozen by its hash. main rejects force-push and deletion; direct pushes
are allowed for the sole maintainer. Stale approvals are discarded. CI runs the suite
on the declared matrix; the frozen hash is checked before every commit. A code PR
touching SPEC.md fails. A spec change
only with the spec-change label and a hash update.

## §28 Client identity
One identity, derived, never typed. The newest Chrome profile the installed curl_cffi
carries supplies the handshake and the headers that go with it: User-Agent, Accept,
Accept-Language, Accept-Encoding, Connection and the low-entropy client hints. The tool
adds only Referer and Cookie, the two fields JA4H excludes from the hash; re-sending the
rest in our own order is what makes the signature hybrid. A route refers to its own
origin; the root URL sends no Referer. Without a Chrome profile in the build the transport
falls back to chrome and the header records it. An explicit --user-agent or --language
replaces the profile's value and the header notes the gap.
