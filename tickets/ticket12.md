# Ticket 12 — static XSS over cache

SPEC: §22
Tier: P2
Depends on: 09

## Allowed paths
egress/analyze/xss.py, tests/test_xss.py, tests/fixtures/xss_*.html

## Contract
1. Static only, over HTML/JS already cached.
2. Levels: login_panel, login_panel_xss_candidate, login_panel_xss_indicated.
3. Only `indicated` is green.
4. Signals: reflected parameter without escaping, value inside a JS string or innerHTML,
   document.write with location.hash, missing CSP and autocomplete on the password.
5. `verified` is only assigned by the auditor; the tool never returns it.
6. No login panel, no finding.

## Acceptance
1. A form with a password field is detected as login_panel.
2. Reflection without escaping plus innerHTML escalates to indicated.
3. A present CSP prevents indicated.
4. document.write with location.hash escalates to indicated.
5. autocomplete on the password is reported as a signal.
6. Only indicated marks green.
7. No panel, no finding.
8. The tool never returns verified.