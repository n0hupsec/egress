# Ticket 25 — cleanup and full English, SPEC included

SPEC: §25, §27
Tier: P1
Depends on: 24

## Allowed paths
SPEC.md, SPEC.sha256, guard.yml, .github/workflows/, tools/trace_check.ps1, verify.ps1,
local-ticket01-review.md, tests/test_spec_language.py

## Contract
1. The leftover root review file is deleted.
2. SPEC.md is translated to English without changing numbering, identifiers, tables or
   rules.
3. The SPEC hash is recomputed with the same normalisation (CR and BOM stripped, the
   `hash:` line blanked) and written to both SPEC.md and SPEC.sha256.
4. guard.yml, the workflows and trace_check.ps1 lose their Spanish messages.
5. A test fails if a non-ASCII Spanish word survives in SPEC.md headings.
6. Nothing else in the tree changes.

## Acceptance
1. `local-ticket01-review.md` is gone.
2. SPEC.md has no Spanish left and keeps all 27 sections.
3. The hash matches after the change.
4. guard.yml, workflows and trace_check.ps1 are English.
5. verify.ps1 exits 0 on main.
6. The suite stays green.