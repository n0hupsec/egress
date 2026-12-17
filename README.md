**English** | [Español](README.es.md)

A black-box advisor for DMZ egress paths. You give it one URL at the DMZ edge.
It reads what the edge exposes, turns that into falsifiable hypotheses about
what is reachable behind it, and prints two ordered lists: what the evidence
supports, and what is still a guess. It advises; it never exploits.

## What this is, in plain words

A company's public website sits in a DMZ: a small exposed network between the
internet and the internal network. The question an auditor asks is: from the
outside, what can I learn about what sits behind that edge?

egress answers that question without attacking anything. You give it one URL.
It reads what the site already publishes — its pages, its headers, its
certificates, its robots.txt — and turns that into a list of hypotheses: "this
path might reach an internal service", "this hostname might be internal", "this
cookie might be scoped too wide". Each hypothesis comes with the reason it is
not proven yet and the exact check that would prove it.

The output is two lists:

- **MAIN**: what the evidence actually supports. Every row was observed directly.
- **CANDIDATES**: what is still a guess. Every row says why it is unproven and
  what would promote it.

The tool never exploits, never authenticates, never brute-forces. It advises; a
human confirms from an isolated lab.

## Words you will see

- **DMZ**: the exposed network between the internet and the internal network.
- **Edge**: the public face of the DMZ — the host and port you point the tool at.
- **Hypothesis**: a falsifiable statement about what might be reachable behind
  the edge.
- **Veracity**: how much evidence backs a hypothesis (V0 to V4).
- **Honeypot**: a sign that the target is a decoy or a trap.
- **Budget**: the hard cap on how many packets the directed phase may send.

## Where you run it

From anywhere that resolves the target: normally the internet, one URL, no credentials.

That position is the point. The tool only ever sees the edge, so every hypothesis
comes from what the edge itself publishes. No root is required and no local read
happens, which also means your own network can never be mistaken for the
target.

It does not need a sensor, an agent, a cloud account or credentials.

## What it does not do

- No exploitation and no authentication attempts.
- No exploitation of XSS; the static check stops at "indicated".
- No packet capture and no local read; every reading is a request it made.
- No claim of reachability it did not observe. Everything unproven goes to
  CANDIDATES with the reason.

## What it reads without knocking

Most of what a DMZ tells you is in what it already sent. The visitor pulls the
page and the resources the page declares, and from those the analyzer reads the
`Content-Security-Policy` origins it trusts, its CORS policy, the domain on its
cookies, the backend names in its proxy headers, its `preconnect` hints and the
forms that post elsewhere. Certificates give up their SANs (on the stdlib client,
or with `--tls-probe` on the impersonated one), redirects give up where the edge
hands over — a redirect to a local host is followed and analyzed, a public one is
named — and the markup gives up its comments, sourcemaps and API bases.

The statics a crawler would ask for are fetched too, and none is a probe: `robots.txt`,
`sitemap.xml`, `security.txt` and `humans.txt`. Their `Disallow` routes, their `loc`
entries and the security.txt URLs are read as what the site declares about itself.

A `sitemapindex` is followed one level, and the child sitemap takes one of the four static
slots, so the passive ceiling does not move. Past 200 `loc` entries in one sitemap the
list is cut and the report says so. A declared route is labelled with the static that
declared it and ranks below a route the page actually calls.

On the same cached page it also grades posture: which security headers are
missing, whether the shipped default page is still installed, whether an error
dumps a stack trace, whether cookies carry `Secure` and `HttpOnly`, whether an
external script has an integrity hash, whether an https page still pulls http
resources, and what `WWW-Authenticate` asks for. A disclosed version is matched
against `egress/data/cves.json`, curated, dated and offline, so no lookup leaves the box.

Administration paths and injection candidates come from that same cached page: a
curated list of panel routes (`/admin`, `/phpmyadmin`, `/manager`, `/console`) is
reported as an endpoint on the target origin, and any form with a named input or any
URL literal carrying a query parameter is listed as a candidate for manual testing.
No payload is ever sent.

Two checks do knock, once each and only when they apply: whether the http URL
redirects to https, and whether a parameter makes the server fetch a URL handed
to it.

## Noise

Path brute force is not the job; ffuf and gobuster do it better. What matters
here is the footprint, so it is published in the header and capped twice: the
passive phase is a handful of requests, and the directed phase goes through the
budget.

`--noise quiet` skips the directed phase entirely. No port and no route is
touched, everything stays a candidate, and the header says `noise: quiet` so the
report states which contract produced it. The default is `normal`.

`--scanports` is the one flag that adds traffic on purpose: it sweeps the curated DMZ
port list (176 entries, one comment per service) inside the same budget as everything
else, requires `--confirm`, and paces at `--scan-rate` probes per second (4 by default).
A timeout reports `filtered` rather than `closed`. It is off by default because it is the
loudest thing the tool can do.

`--gambles` runs the SPEC 14 betting set (`/.git/HEAD`, `/.env`, `/backup.zip`,
`/actuator/env`, `/v2/api-docs`). It is off by default: those paths are the first thing a
WAF flags.

When the target pushes back — two consecutive 403, 429 or 503 responses — the directed
phase stops and the header says `blocked: yes`. A numeric `Retry-After` on 429 or 503 is
honoured, capped at 30 seconds.

[![nginx access log of the lab: one browser session and one egress run](docs/docker-log.png)](docs/docker-log.png)
172.19.0.1 - - [16/Dec/2026:14:03:27 +0000] "GET /create-offer HTTP/1.1" 200 1010 "http://localhost:4200/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36" "-"

## Install

Python 3.11 or newer, and one command:
pipx install .

`curl_cffi` and `cryptography` come with the package, so the browser client, its TLS
handshake and the certificate reader are there on the first run. On a system Python that
refuses `pip install` outside a virtual environment, which is the case on Debian and
Kali, `pipx` is the short path; a `python -m venv` plus `pip install .` inside it works
the same.

Running from the source tree without installing also works, but the client falls back
to the stdlib, which leaves Python's TLS fingerprint behind, and says so on stderr.
git clone https://github.com/n0hupsec/egress
cd egress
python3 -m egress --help

`--transport` defaults to `real`. `--transport fake` swaps in a fixture double for
tests and demos, which needs no network.

## The trust model

This is the part worth reading. egress is not a scanner that prints everything
it saw; it is a decision model over evidence, and most of the code exists to
keep unproven things out of the top of the report.

Every hypothesis carries a veracity grade:

| Grade | Meaning |
| --- | --- |
| V0 | Refuted by a decisive observation |
| V1 | One weak source, or inference only |
| V2 | One decisive observation, or two to three supporting |
| V3 | Two decisive observations, or six supporting |
| V4 | Reserved for the auditor; never assigned by the tool |

Grades are capped, not averaged, and only the binding cap is recorded. Two
absences are distinguished on purpose: `none` is a decisive check that ran and
found nothing, `unknown` is a check that never ran. Collapsing them is how
scanners end up lying.

The report is split by what it can defend:

- **MAIN** requires a direct observation, zero unresolved alternatives and no
  purely heuristic evidence. A MAIN item is green-marked `[+]` only when it
  also has no high honeypot and either a preauth signal or an interest of at
  least 70.
- **CANDIDATES** is everything else, and every candidate has to carry
  `why_unverified` and `promote_if`, the exact check that would move it up.

A thin MAIN with candidates present emits `main list thin, review candidates`
rather than padding. The tool would rather show three defended findings than
thirty undefended ones.

## A real run

The command below is reproducible: it points at the author's own page, which carries a
few deliberate positives, and it needs no lab.
py -3.13 -m egress --transport real --format md --brief --no-sources --confirm --force --budget 30 --scope n0hupsec.github.io http://n0hupsec.github.io

The full report of a run like this is in [`reports/`](reports). It
opens with a one-line-per-finding table, then the reasoning and the command behind each
row.

A row is marked `[+]` when it is defended: a direct observation, no high honeypot and
either a preauth signal or an interest of at least 70. When nothing reaches that bar the
report says so, and that is the honest result: a page that answers does not prove a
crossing.

[![Salida de egress contra el host de laboratorio](docs/egress-result.png)](docs/egress-result.png)

_Lanzamiento real contra el host de laboratorio._

## Client signature

Every request identifies itself as a browser, not as the tool. The default client is
`curl_cffi`, and its profile carries the whole identity as one set: User-Agent, header
order, client hints and handshake. The default is the newest Chrome profile the installed
`curl_cffi` carries, which is Windows: in a DMZ the platform that stands out is the one
that is not there, and an office fleet is Windows.

The tool adds only `Referer` and `Cookie` — the two fields JA4H excludes from the hash.
Re-sending the rest in our own order is what makes the signature hybrid, so the profile
keeps it. An explicit `--user-agent` or `--language` replaces the profile's value and the
header notes the gap.

The string and the client hints are derived from the profile rather than copied out of
it: its major, the Windows platform token, the `Sec-CH-UA` brand list Chromium computes
for that major. `Sec-CH-UA-Platform` says `"Windows"`, the arch is `x86`, the bitness `64`
and the platform version is a Windows 11 one, so nothing contradicts the string. Chrome's
TLS and HTTP/2 handshake has been identical across 152 to 154, so the profile only has to
be a Chrome one and the version travels where it is read: a server can tell 154 from a
later major by the strings alone, not by the handshake. `--impersonate` takes any profile
the build ships; `none` switches to the stdlib client and leaves Python's TLS fingerprint
behind.

The fake brand and its order are computed from the major, not typed, so a version bump
cannot leave behind a brand list no real Chrome sends. When the installed `curl_cffi`
ships no Chrome profile at all, the transport falls back to `chrome` and the header
records it.

Certificates are read from the established socket on the stdlib client. On the
impersonated client the TLS probe is opt-in (`--tls-probe`): a second handshake from the
same IP with a different JA3 is a tell, so it is off by default and the header says
`cert SANs unavailable: TLS probe disabled`. With `--tls-probe` the report keeps the SAN
evidence at the cost of that second handshake.

| Flag | Effect |
| --- | --- |
| `--user-agent TEXT` | the User-Agent sent; a `Mozilla/` value keeps the browser header set, anything else sends the plain auditor headers |
| `--referer URL` | a Referer on every request |
| `--language TEXT` | the Accept-Language sent; the profile decides by default |
| `--jitter WINDOW` | pause before each directed request: `lognormal:M,S` (default `0.7,0.9`), `A-B` uniform, `S` zero to S, `0` off. Passive assets use 0.02-0.15 s |
| `--impersonate BROWSER` | the curl_cffi profile for the handshake and HTTP/2; the newest Chrome one by default, `none` forces the stdlib client |
| `--tls-probe` | read the peer certificate with a second handshake; off by default |
| `--ca-bundle PATH` | a PEM file with the CA that signs the targets, for internal PKI |
| `--insecure` | no certificate verification; the header says so |

`EGRESS_USER_AGENT` sets the User-Agent without repeating the flag. The header names the
client and the TLS policy, so the report never hides which footprint the run left behind.

## Budget

Probing is the only thing that touches the target, so it is capped twice.

| Limit | Default | With `--confirm` |
| --- | --- | --- |
| Packets per run | 10 | 30 |
| Packets, role unknown | 6 | 6 |
| Packets per burst | 3 | 3 |
| Seconds between bursts | 20 | 20 |
| Negatives per window | 8 | 8 |
| Window | 60 s | 60 s |

A high honeypot signal multiplies the packet budget by 0.6 and caps the
crossing at V2. `--budget N` is a hard ceiling over every directed packet: routes,
posture checks and gambles all count against it, and the engine is handed what is
left, not the total. The passive phase keeps its own counter and never eats the
directed allowance. Budget zero at PROBE jumps to SELECT instead of aborting.

The header publishes the footprint in graduated bands of every packet the target saw
(passive, directed and port connects) against that ceiling: `<5%`, `<10%`, `<25%`,
`<50%`, `<75%`, `<100%` or `100%`. It answers one question: how much of a trace the
run leaves for a forensic analyst to reconstruct. It also publishes `spent` (packets
actually sent) and `blocked` (`yes` when the target pushed back).

The numbers are a starting point chosen for a quiet assessment, not a
measurement. They live in `egress/data/opsec.yaml` and are meant to be edited per
engagement.

## Scope and the crossing proof

`--scope` declares what the engagement allows: a comma-separated list of hosts, dot-suffixes and CIDRs. Anything outside it is not touched: routes, posture checks and gambles are degraded as `out of scope` without spending a packet. A redirect to a local host (private, unqualified or a private suffix) is followed and analyzed with its own source; a redirect to a public host is named and not probed. No scope means everything is in scope.

`--listen ADDR:PORT` opens a listener on the audit host. The `ssrf_param` check then hands the target `http://ADDR:PORT/<token>` instead of a dead marker, and confirms only when that token comes back. That is a request the target itself made: the difference between a reflection and a crossing. `--listen-public HOST` sets the host the target should call back; it defaults to the bind address, which is wrong when you bind `0.0.0.0`. Without `--listen` the check stays a heuristic and the report says so.

`--internal ADDR:PORT` adds two timed fetches through the same parameter, one to the internal address and one to `10.255.255.1` (a private address that does not answer). Both times go to the header as a `timing:` line. Nothing is confirmed from them: a wide difference is evidence that the internal host answered from the target, and the auditor decides.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Report produced |
| 1 | Unclassified failure |
| 2 | Usage error |
| 3 | Retired: root is never required |
| 4 | Retired: no local route is needed |
| 5 | Nothing viable at SELECT and no `--force` |
| 6 | EXIT reached without a report |
| 7 | Partition failure |
| 8 | Retired: there is no observe window |

## Architecture

| Module | Responsibility |
| --- | --- |
| `collect/` | Fetching: transport, recon visitor, external sources, local reads |
| `collect/probes/` | Executing a probe over the wire |
| `analyze/` | Offline extraction from cached HTML and JS |
| `infer/` | Honeypot signals, origin against edge |
| `model/` | Observation, hypothesis, veracity, interest |
| `plan/` | Ports, gambles, ordering, budget, validation |
| `report/` | Partition, header, render |
| `app.py`, `pipeline.py`, `state.py` | Orchestration, stages, state machine |

## Known limits

- Honeypot bands are arithmetic over local signals. They have not been
  validated against a live NGFW.
- The lab proves the decision path end to end on one machine; it does not
  prove behaviour across a real firewall.
- The handshake is Chrome's only while `curl_cffi` is the client. On the stdlib fallback
  (`--impersonate none`, or running from the tree without installing) a JA3 fingerprint is
  Python's, whatever the User-Agent says.
- The version is the profile's, not the latest Chrome: the handshake has not moved
  since 152, so a version-keyed JA3 database reads the profile's major. Forcing
  `--user-agent` newer only widens that gap.
- The TLS probe is off by default on the impersonated client; `cert_san_on_ip` is only
  available with `--tls-probe` or on the stdlib client.
- The exposure verdict uses five signals: `cert_san_on_ip`, `non_cdn_ports`,
  `aaaa_unproxied`, `cdn_asn` (curated range table) and `cf_ray_header`. A CDN range
  missing from the table is a false negative, never a false positive.
