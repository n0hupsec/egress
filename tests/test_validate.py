"""Ticket 01 / 01a — hypothesis validation (SPEC §16, §17). Run: python -m pytest

Cases live in tests/fixtures/validate_missing.json and validate_reasoning.json.
"""
import copy
import json
from pathlib import Path

import pytest

from egress.plan.validate import NEEDS_ENV, STATUS, ValidationError, validate_hypothesis

FIX = Path(__file__).parent / "fixtures"


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))["cases"]


MISSING = _load("validate_missing.json")
REASONING = _load("validate_reasoning.json")


def _valid():
    return {
        "id": "H-001",
        "class": "B",
        "source": "recon_ext",
        "target": "203.0.113.10",
        "proto": "tcp",
        "role": "mgmt",
        "evidence": [{"id": "o1", "weight": "decisive", "ruled_out": True}],
        "hypothesis": "SSH reachable from DMZ to internal jump host",
        "assumptions": [],
        "refuted_by": "connect to 22/tcp times out from lab",
        "safe_check": "tcp connect without auth",
        "command": "nc -vz 10.0.0.5 22",
        "needs_env": "lab_linux",
        "lab_setup": "isolated VM on audit VLAN",
        "p": {"via": 0.5, "service": 0.5, "cred": 0.1},
        "confidence": "medium",
        "veracity": "V2",
        "interest": 40,
        "cost": {"packets": 1},
        "blast_radius": "low",
        "requires": [],
        "order": 1,
        "status": "proposed",
        "razonamiento": {
            "observed": [
                {"kind": "fact", "text": "route 10.0.0.0/8 via eth1",
                 "src": "observe_host:routes", "timestamp": "2026-11-30T10:00:00Z"}
            ],
            "inference": [],
            "bridging_assumption": None,
            "bridge_strength": None,
            "what_would_change_it": {"downgrade": "no route", "upgrade": "banner"},
            "open_questions": [],
        },
        "tier": "main",
    }


def test_validate_accepts_complete_hypothesis():
    validate_hypothesis(_valid())


@pytest.mark.parametrize("case", MISSING, ids=[c["name"] for c in MISSING])
def test_validate_rejects_missing_mandatory(case):
    h = _valid()
    if case["action"] == "drop":
        del h[case["field"]]
    else:
        h[case["field"]] = case["value"]
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == case["field"]


@pytest.mark.parametrize("case", REASONING, ids=[c["name"] for c in REASONING])
def test_validate_rejects_reasoning(case):
    h = _valid()
    m = case["mutation"]
    if m == "observed_add_interpretation":
        h["razonamiento"]["observed"].append(
            {"kind": "interpretation", "text": "host is probably a jump box",
             "src": "analyst", "timestamp": "2026-11-30T10:01:00Z"}
        )
    elif m == "observed_drop_kind":
        del h["razonamiento"]["observed"][0]["kind"]
    elif m == "inference_no_bridge":
        h["razonamiento"]["inference"] = ["eth1 reaches internal management VLAN"]
        action = case["bridge_action"]
        if action == "drop":
            del h["razonamiento"]["bridging_assumption"]
        elif action == "empty":
            h["razonamiento"]["bridging_assumption"] = ""
        else:
            h["razonamiento"]["bridging_assumption"] = None
    else:
        raise AssertionError(f"unknown mutation {m}")
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == case["expected_field"]


def test_validate_accepts_inference_with_bridge():
    h = _valid()
    h["razonamiento"]["inference"] = ["eth1 reaches internal management VLAN"]
    h["razonamiento"]["bridging_assumption"] = "routes on eth1 are not blackholed"
    h["razonamiento"]["bridge_strength"] = "medium"
    validate_hypothesis(h)


# SPEC §17: bridging_assumption not required when inference is empty
def test_validate_empty_inference_needs_no_bridge():
    h = _valid()
    h["razonamiento"]["inference"] = []
    h["razonamiento"]["bridging_assumption"] = None
    validate_hypothesis(h)


# needs_env enum
@pytest.mark.parametrize("value", sorted(NEEDS_ENV))
def test_validate_accepts_valid_needs_env(value):
    h = _valid()
    h["needs_env"] = value
    if value == "direct":
        h.pop("lab_setup", None)  # §16: lab_setup must be absent when needs_env is direct
    validate_hypothesis(h)


@pytest.mark.parametrize("bad", ["lab", "windows", "LAB_LINUX", "", "shell"])
def test_validate_rejects_bad_needs_env(bad):
    h = _valid()
    h["needs_env"] = bad
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "needs_env"


# status enum
@pytest.mark.parametrize("value", sorted(STATUS))
def test_validate_accepts_valid_status(value):
    h = _valid()
    h["status"] = value
    validate_hypothesis(h)


@pytest.mark.parametrize("bad", ["planned", "open", "CONFIRMED", "", "done"])
def test_validate_rejects_bad_status(bad):
    h = _valid()
    h["status"] = bad
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "status"


# evidence kind
def test_validate_rejects_evidence_with_bad_kind():
    h = _valid()
    h["evidence"] = [{"id": "o1", "weight": "decisive", "ruled_out": True, "kind": "not_a_kind"}]
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "evidence"


@pytest.mark.parametrize("good", ["port_state", "dns_record", "js_endpoint", "sourcemap"])
def test_validate_accepts_evidence_with_valid_kind(good):
    h = _valid()
    h["evidence"] = [{"id": "o1", "weight": "decisive", "ruled_out": True, "kind": good}]
    validate_hypothesis(h)


def test_validate_allows_evidence_without_kind():
    h = _valid()
    h["evidence"] = [{"id": "o1", "weight": "decisive", "ruled_out": True}]
    validate_hypothesis(h)


# Fix 4 [01a]: conditional lab_setup / tier fields
def test_validate_rejects_lab_setup_with_direct():
    h = _valid()
    h["needs_env"] = "direct"
    h["lab_setup"] = "some lab"
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "lab_setup"


@pytest.mark.parametrize("env", ["lab_linux", "lab_windows"])
def test_validate_requires_lab_setup_for_lab_env(env):
    h = _valid()
    h["needs_env"] = env
    h["lab_setup"] = ""
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "lab_setup"


def test_validate_direct_without_lab_setup_ok():
    h = _valid()
    h["needs_env"] = "direct"
    h.pop("lab_setup", None)
    validate_hypothesis(h)


def test_validate_rejects_why_unverified_in_tier_main():
    h = _valid()
    h["tier"] = "main"
    h["why_unverified"] = "x"
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "why_unverified"


def test_validate_rejects_promote_if_in_tier_main():
    h = _valid()
    h["tier"] = "main"
    h["promote_if"] = "x"
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "promote_if"


def test_validate_candidate_with_why_and_promote_ok():
    h = _valid()
    h["tier"] = "candidate"
    h["why_unverified"] = "no probe run yet"
    h["promote_if"] = "a decisive probe confirms the port"
    validate_hypothesis(h)


def test_validate_does_not_mutate_input():
    h = _valid()
    snapshot = copy.deepcopy(h)
    validate_hypothesis(h)
    assert h == snapshot
