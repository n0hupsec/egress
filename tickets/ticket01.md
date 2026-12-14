# 01 - model, veracity and validation

Scope: the Observation model, the per-rule veracity calculation, and validation of the
hypothesis object with its rejections.
Allowed paths: egress/model/, egress/plan/validate.py, tests/test_veracity.py,
tests/test_validate.py, tests/fixtures/veracity_*.json
Out of scope: interest, order, network, report.
Fixtures: veracity_signals.json (signal/grade pairs), veracity_caps.json (one case per cap),
veracity_unknown.json (no executed decisive signal), validate_missing.json (one case per
missing required field), validate_reasoning.json (observed with an interpretation;
inference without a bridge).
Acceptance criteria:
- [ ] decisive=3, supporting=1, exact=5, only with ruled_out:true
- [ ] 0 + executed decisive => none; 0 + none executed => unknown
- [ ] 1-2 => V1, 3-5 => V2, >=6 => V3
- [ ] caps: inference alone => V2; weak source => V1; requires unconfirmed => V2; refuted => V0
- [ ] the tool never assigns V4
- [ ] the inputs are stored, not just the grade
- [ ] rejection when refuted_by, safe_check, command or evidence is missing
- [ ] rejection when observed carries an interpretation, or inference has no bridge
