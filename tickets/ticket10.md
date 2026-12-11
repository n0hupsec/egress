# Ticket 10 — RECON_EXT without packets and RESOLVE

SPEC: §7, §10
Tier: P1
Depends on: 09

## Allowed paths
egress/collect/transport.py, egress/collect/recon.py, egress/infer/resolve.py,
tests/test_recon.py, tests/test_resolve.py, tests/fixtures/recon_*.txt,
tests/fixtures/recon_*.html

## Contract
1. Injectable transport (url -> response with final url, status, headers and body); tests
   do not touch the network.
2. RECON_EXT without packets: crt.sh, DNS (A/AAAA/CNAME/MX/TXT/NS/SOA), ASN, WHOIS,
   Wayback/CDX, gau, waybackurls, GitHub by domain and keyed indexes.
3. As a visitor, at most 2 and a known static asset is preferred over the root:
   robots.txt capturing Disallow, sitemap.xml, security.txt, humans.txt, /.well-known/,
   favicon hash, 404 page, TLS chain and headers.
4. Redirects are followed; a redirect to another domain is out of scope, reported and not
   probed.
5. Every subdomain is ranked by interest; 20 on screen and the rest behind --all. Dedupe
   by fingerprint (title and header signature), one representative per cluster, with size.
6. RESOLVE scores origin against edge signals, with evidence per signal and a normalised
   probability. Only edge is declared and the origin becomes its own hypothesis.

## Acceptance
1. The fake transport serves fixtures and counts calls.
2. An external redirect is reported and not probed.
3. robots.txt captures the Disallow lines.
4. Fingerprint dedupe leaves one representative per cluster and records the size.
5. Ranking orders by interest and --all exposes the rest.
6. Origin wins with a direct A, certificate SAN and non-CDN ports.
7. Edge wins with a CNAME to a CDN, CDN ASN and a cf-ray header.
8. Only an edge verdict declares the origin as a hypothesis.
9. Every signal scores with its evidence and both probabilities sum to 1.