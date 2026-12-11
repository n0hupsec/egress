# Ticket 09 — offline ANALYZE and source hardening

SPEC: §8, §9
Tier: P1
Depends on: 07b

## Allowed paths
egress/analyze/, tests/test_analyze.py, tests/fixtures/analyze_*.html,
tests/fixtures/analyze_*.js, tests/fixtures/analyze_*.txt

## Contract
1. Cached HTML/JS only, zero packets.
2. Extracts internal and staging hostnames, API bases, endpoint paths, sourceMappingURL
   and source maps, HTML comments and pending markers with a path, candidate secrets,
   TXT verification tokens, SPF includes and Disallow paths.
3. Kinds: js_endpoint, api_base, html_comment, sourcemap, secret_candidate, txt_token,
   spf_include, disallowed_path.
4. Everything feeds interest and open_questions; nothing promotes on its own.
5. secret_candidate requires a known prefix or high entropy, AND a context token, AND not
   a placeholder.
6. js_endpoint requires a well-formed path or host and not a library path.
7. internal_hostname requires no dot, or .local/.corp/.lan, or RFC1918, or a sibling
   domain.
8. A result is deduplicated by kind and value; output order is stable.

## Acceptance
1. Every kind has its extractor and its fixture.
2. A prefixed secret with context passes; without context it does not.
3. A known placeholder is discarded.
4. A library path (node_modules, cdn.jsdelivr, webpack) is discarded as js_endpoint.
5. sourceMappingURL is extracted and its path marked as sourcemap.
6. A comment with a pending marker and a path counts as html_comment with that path.
7. An RFC1918 hostname and .local are internal; a public domain is not.
8. Two occurrences of the same value leave a single result.