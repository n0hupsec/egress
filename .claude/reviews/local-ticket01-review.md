# Local Review: ticket 01 — PHASE B (model + veracity + validation)

**Reviewed**: 2026-11-30
**Mode**: Local (no commits, no remote — PR mode unavailable)
**Decision**: APPROVE (after 1 fix applied in-review)

## Auto-fail gates
| Gate | Result |
|---|---|
| Touches SPEC.md | PASS — read-only, mtime 16:12:29 (pre-session) |
| Touches tests/ in PHASE B | PASS — last test write 16:43:15, before lock and before first impl file (16:46:30) |
| PROBE action without affects | N/A — no PROBE code in scope |

## AC to test mapping (all mapped)
| AC | Test |
|---|---|
| decisive=3, supporting=1, exact=5, only with ruled_out:true | test_veracity_single_weight, test_veracity_not_ruled_out_scores_zero, test_veracity_signal_weights_and_bands |
| 0 + executed decisive => none; not executed => unknown | test_veracity_zero_none_vs_unknown |
| 1-2 V1, 3-5 V2, >=6 V3 | test_veracity_band_boundaries |
| caps | test_veracity_caps |
| never V4 | test_veracity_never_assigns_V4, test_veracity_has_no_V4_override |
| the entries are stored | test_veracity_stores_inputs, test_veracity_inputs_are_a_snapshot |
| rejection without refuted_by/safe_check/command/evidence | test_validate_rejects_missing_mandatory |
| rejection of observed with interpretation / inference without bridge | test_validate_rejects_observed_interpretation, test_validate_rejects_observed_without_fact_kind, test_validate_rejects_inference_without_bridge |

## Ordered checks
- Quality bar (S3), efficiency bar (S4), lexicographic tie-breaks (S20), honeypot arithmetic (S21), MAIN/CANDIDATES partition (S23): out of ticket 01 scope; no code touches them.
- Hot-spots (S18 arithmetic + caps): probed with 7 extra cases (lowest-cap-wins with two caps, refuted on empty, requires-unconfirmed at zero, caps never raise, inputs deep-copied, whitespace command, non-list evidence).

## Findings
### HIGH (fixed)
- egress/plan/validate.py:14 — SPEC S16 "rejected without refuted_by, safe_check, command or evidence" — failing test: probe `test_whitespace_command_rejected` (`command: "   "` accepted). Fix: strings are blank after strip(). Probe now passes; suite 58/58.
  - The regression test lives in the scratchpad only: tests/ is locked in PHASE B. Adding it to tests/test_validate.py needs a PHASE A reopen.

### CRITICAL / MEDIUM / LOW
None with a failing test.

## Notes (not findings)
- tests/__pycache__/*.pyc are untracked; a .gitignore is outside the ticket Allowed paths.

## Validation
| Check | Result |
|---|---|
| Tests (python -m pytest) | Pass 58/58 |
| Probe suite | Pass 7/7 |
| Type check / lint / build | Skipped (none configured) |