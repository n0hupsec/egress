**English** | [Español](README.es.md)

egress is a black-box advisor for DMZ egress paths. You give it one URL at the
DMZ edge. It reads what the edge exposes, turns that into falsifiable hypotheses
about what is reachable behind it, and prints two ordered lists: what the
evidence supports and what is still a guess. It advises; it never exploits.

```
pipx install .
egress https://dmz.example/ --no-sources --noise quiet
```

The header states the client, the packets spent and the exposure verdict. MAIN
holds what was observed directly; CANDIDATES everything else, each row with
why_unverified and the exact check that would promote it. Four full runs are in
[reports/](reports).

## At a glance

| Aspect | Value |
| --- | --- |
| Position | anywhere that resolves the target; one URL; no credentials |
| Needs | Python 3.11+; curl_cffi and cryptography come with the package |
| Footprint | a handful of passive GETs; --confirm opens directed probing inside the budget |
| Never | exploits, authenticates, brute-forces, reads the local host |
| Says no | unproven stays in CANDIDATES with the reason and the check that would move it |

## Glossary

| Word | Meaning |
| --- | --- |
| DMZ | exposed network between the internet and the internal one |
| Edge | public face: the host and port you point the tool at |
| Hypothesis | falsifiable statement about what is reachable behind the edge |
| Veracity | how much evidence backs a hypothesis (V0 to V4) |
| Honeypot | sign that the target is a decoy or a trap |
| Budget | hard cap on the directed packets |

## What it does not do

- No exploitation and no authentication attempts; the XSS check stops at "indicated".
- No packet capture and no local read; every reading is a request it made.
- No claim of reachability it did not observe.

## What it reads without knocking

The visitor pulls the page and the resources it declares; the analyzer reads the
cached copy:

- Content-Security-Policy origins, CORS policy, cookie domain, backend names in
  proxy headers, preconnect hints, forms that post elsewhere.
- Comments, sourcemaps and API bases in the markup.
- Certificates (SAN): on the stdlib client, or with --tls-probe on the
  impersonated one.
- Redirects: a local target is followed and analyzed, a public one is named.
- The statics a crawler asks for (robots.txt, sitemap.xml, security.txt,
  humans.txt) and the routes they declare.
- Posture: missing headers, shipped default page, verbose errors, cookie flags,
  SRI, mixed content, WWW-Authenticate, versions matched against
  egress/data/cves.json (offline, curated).
- Panel routes (/admin, /phpmyadmin, ...) and injection candidates, from the
  same page.

Two checks do knock, once each and only when they apply: the https redirect and
the SSRF parameter.

## Noise

Path brute force is not the job; the footprint is capped twice and published in
the header.

- --noise quiet skips the directed phase: no port, no route, everything stays a
  candidate. Default is normal.
- --scanports sweeps the curated DMZ port list inside the same budget, requires
  --confirm, paces at --scan-rate probes per second (4 by default).
- --gambles runs the SPEC 14 betting set (/.git/HEAD, /.env, ...). Off by
  default.
- Two consecutive 403, 429 or 503 stop the directed phase and the header says
  blocked: yes. A numeric Retry-After is honoured, capped at 30 seconds.

[![nginx access log of the lab: one directed request from the egress run](docs/docker-log.png)](docs/docker-log.png)

```
172.19.0.1 - - [17/Dec/2026:23:56:38 +0000] "GET /articles HTTP/1.1" 200 1010 "http://localhost:4200/" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36" "-"
```

## Install

```
pipx install .
```

Running from the source tree works too, but the client falls back to the stdlib
and leaves Python's TLS fingerprint behind; it says so on stderr.

```
git clone https://github.com/n0hupsec/egress
cd egress
python3 -m egress --help
```

--transport defaults to real; fake is a fixture double for tests and demos.

The package also ships `egress-gui`, a small dark-themed Tkinter window over
the same CLI: same flags, a live command preview and a Save button. From the
tree: `py -3 -m egress.gui`.

[![egress GUI](docs/gui.png)](docs/gui.png)

_egress GUI_

## The trust model

egress is a decision model over evidence, not a scanner that prints what it saw.

| Grade | Meaning |
| --- | --- |
| V0 | Refuted by a decisive observation |
| V1 | One weak source, or inference only |
| V2 | One decisive observation, or two to three supporting |
| V3 | Two decisive observations, or six supporting |
| V4 | Reserved for the auditor; never assigned by the tool |

Grades are capped, not averaged; only the binding cap is recorded. none is a
decisive check that ran and found nothing; unknown is a check that never ran.

- MAIN requires a direct observation, zero unresolved alternatives and no purely
  heuristic evidence. A row is green-marked [+] only when it also has no high
  honeypot and either a preauth signal or an interest of at least 70.
- CANDIDATES is everything else; every row carries why_unverified and promote_if.

A thin MAIN with candidates present emits "main list thin, review candidates".

## A real run

The capture below is the passive run against the author's own page; the directed
commands need a budget and permission.

```
py -3 -m egress --transport real --format md --no-sources --noise quiet https://n0hupsec.github.io/
py -3 -m egress --transport real --format md --no-sources --confirm --budget 30 https://n0hupsec.github.io/
py -3 -m egress --transport real --format md --no-sources --confirm --budget 30 http://localhost:4200/
```

[![egress output against n0hupsec.github.io](docs/egress-result.png)](docs/egress-result.png)

_Candidate list of the passive run against n0hupsec.github.io: DNS names, secrets, comments and proxy headers, not only routes._

## Client signature

The default client is curl_cffi and its profile carries the whole identity as
one set: User-Agent, header order, client hints and handshake. The tool adds
only Referer and Cookie, the two fields JA4H excludes from the hash.

An explicit --user-agent or --language replaces the profile's value and the
header notes the gap. --impersonate none switches to the stdlib client and
leaves Python's TLS fingerprint behind.

| Flag | Effect |
| --- | --- |
| --user-agent TEXT | User-Agent sent; a Mozilla/ value keeps the browser header set |
| --referer URL | Referer on every request |
| --language TEXT | Accept-Language; the profile decides by default |
| --jitter WINDOW | lognormal:M,S (default 0.7,0.9), A-B uniform, S zero to S, 0 off |
| --impersonate BROWSER | curl_cffi profile for handshake and HTTP/2 |
| --tls-probe | read the peer certificate with a second handshake; off by default |
| --ca-bundle PATH | PEM with the CA that signs the targets |
| --insecure | no certificate verification; the header says so |

The header names the client and the TLS policy.

## Budget

| Limit | Default | With --confirm |
| --- | --- | --- |
| Packets per run | 10 | 30 |
| Packets, role unknown | 6 | 6 |
| Packets per burst | 3 | 3 |
| Seconds between bursts | 20 | 20 |
| Negatives per window | 8 | 8 |
| Window | 60 s | 60 s |

A high honeypot multiplies the packet budget by 0.6 and caps the crossing at V2.
--budget N is a hard ceiling over every directed packet (routes, posture
checks, gambles). Budget zero at PROBE jumps to SELECT instead of aborting.
Numbers live in egress/data/opsec.yaml.

## Scope and the crossing proof

- --scope declares hosts, dot-suffixes and CIDRs. Anything outside is degraded
  as "out of scope" without spending a packet.
- --listen ADDR:PORT gives the target `http://ADDR:PORT/token` for the SSRF
  check; it confirms only when the token comes back. --listen-public HOST sets
  the host the target should call.
- --internal ADDR:PORT adds two timed fetches, one to the internal address and
  one to 10.255.255.1; the times go to the header as a timing: line.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Report produced |
| 1 | Unclassified failure |
| 2 | Usage error |
| 3 | Retired: root is never required |
| 4 | Retired: no local route is needed |
| 5 | Nothing viable at SELECT and no --force |
| 6 | EXIT reached without a report |
| 7 | Partition failure |
| 8 | Retired: there is no observe window |

## Architecture

| Module | Responsibility |
| --- | --- |
| collect/ | Fetching: transport, recon visitor, external sources |
| collect/probes/ | Executing a probe over the wire |
| analyze/ | Offline extraction from cached HTML and JS |
| infer/ | Honeypot signals, origin against edge |
| model/ | Observation, hypothesis, veracity, interest |
| plan/ | Ports, gambles, ordering, budget, validation |
| report/ | Partition, header, render |
| app.py, pipeline.py, state.py | Orchestration, stages, state machine |

## Exposure verdict

From the resolved IP the header says edge, origin or unknown. Origin signals:
certificate SAN on the IP, open non-CDN ports, unproxied AAAA, a datacenter
reverse DNS. Edge signals: CDN ASN from a curated range table, a CDN reverse
DNS, a cache header. With neither, unknown.

## Known limits

- Behind a large CDN the verdict is edge; the origin does not show.
- The honeypot signals are heuristic; not validated against a live NGFW.
- The lab proves the decision path on one machine, not across a real firewall.
- With the stdlib fallback the TLS fingerprint is Python's.
- The TLS probe is off by default: cert_san_on_ip only appears with --tls-probe
  or on the stdlib client.
