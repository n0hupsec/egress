# Local Review: ticket 01 — PHASE B (model + veracidad + validación)

**Reviewed**: 2026-11-30
**Mode**: Local (no commits, no remote — PR mode unavailable)
**Decision**: APPROVE (after 1 fix applied in-review)

## Auto-fail gates
| Gate | Result |
|---|---|
| Touches SPEC.md | PASS — read-only, mtime 16:12:29 (pre-session) |
| Touches tests/ in PHASE B | PASS — last test write 16:43:15, before lock and before first impl file (16:46:30) |
| PROBE action without affects | N/A — no PROBE code in scope |

## AC → test mapping (all mapped)
| AC | Test |
|---|---|
| decisive=3, supporting=1, exacto=5, solo ruled_out:true | test_veracity_single_weight, test_veracity_not_ruled_out_scores_zero, test_veracity_signal_weights_and_bands |
| 0 + decisivas ejecutadas => none; sin ejecutar => unknown | test_veracity_zero_none_vs_unknown |
| 1-2 V1, 3-5 V2, >=6 V3 | test_veracity_band_boundaries |
| topes | test_veracity_caps |
| nunca V4 | test_veracity_never_assigns_V4, test_veracity_has_no_V4_override |
| se guardan las entradas | test_veracity_stores_inputs, test_veracity_inputs_are_a_snapshot |
| rechazo sin refuted_by/safe_check/command/evidence | test_validate_rejects_missing_mandatory |
| rechazo observed con interpretación / inference sin puente | test_validate_rejects_observed_interpretation, test_validate_rejects_observed_without_fact_kind, test_validate_rejects_inference_without_bridge |

## Ordered checks
- Quality bar (§3), efficiency bar (§4), lexicographic tie-breaks (§20), honeypot arithmetic (§21), MAIN/CANDIDATES partition (§23): out of ticket 01 scope; no code touches them.
- Hot-spots (§18 arithmetic + caps): probed with 7 extra cases (lowest-cap-wins with two caps, refuted on empty, requires-unconfirmed at zero, caps never raise, inputs deep-copied, whitespace command, non-list evidence).

## Findings
### HIGH (fixed)
- egress/plan/validate.py:14 — SPEC §16 "Se rechaza sin refuted_by, safe_check, command o evidence" — failing test: probe `test_whitespace_command_rejected` (`command: "   "` accepted). Fix: strings are blank after strip(). Probe now passes; suite 58/58.
  - Regression test lives in scratchpad only: tests/ is locked in PHASE B. Adding it to tests/test_validate.py needs a PHASE A reopen.

### CRITICAL / MEDIUM / LOW
None with a failing test.

## Notes (not findings)
- tests/__pycache__/*.pyc are untracked; a .gitignore is outside ticket Allowed paths.

## Validation
| Check | Result |
|---|---|
| Tests (python -m pytest) | Pass 58/58 |
| Probe suite | Pass 7/7 |
| Type check / lint / build | Skipped (none configured) |
