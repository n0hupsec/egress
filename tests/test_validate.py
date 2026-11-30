"""Ticket 01 — hypothesis validation (SPEC §16, §17). Run from repo root: python -m pytest

Validate cases are inline (decision: ticket Allowed paths do not cover
tests/fixtures/validate_*.json). They play the role of validate_missing.json
and validate_reasoning.json.

Contract fixed by these tests:
  egress.plan.validate.validate_hypothesis(h: dict) -> None   (raises on reject)
  egress.plan.validate.ValidationError(Exception) with attribute .field (str)
  observed[] entries carry kind: "fact" | "interpretation"; only "fact" is accepted.
"""
import copy

import pytest

from egress.plan.validate import ValidationError, validate_hypothesis


def _valid():
    return {
        "id": "H-001",
        "class": "B",
        "source": "recon_ext",
        "target": "203.0.113.10",
        "proto": "tcp",
        "role": "mgmt",
        "evidence": [{"id": "o1", "kind": "decisive", "ruled_out": True}],
        "hypothesis": "SSH reachable from DMZ to internal jump host",
        "assumptions": [],
        "refuted_by": "connect to 22/tcp times out from lab",
        "safe_check": "tcp connect without auth",
        "command": "nc -vz 10.0.0.5 22",
        "needs_env": "lab",
        "lab_setup": "isolated VM on audit VLAN",
        "p": {"via": 0.5, "service": 0.5, "cred": 0.1},
        "confidence": "medium",
        "veracity": "V2",
        "interest": 40,
        "cost": {"packets": 1},
        "blast_radius": "low",
        "requires": [],
        "order": 1,
        "status": "planned",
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


# AC: reject if refuted_by, safe_check, command or evidence is missing
# (inline validate_missing: one case per mandatory field)
VALIDATE_MISSING = [
    ("missing_refuted_by", "refuted_by", "drop"),
    ("missing_safe_check", "safe_check", "drop"),
    ("missing_command", "command", "drop"),
    ("missing_evidence", "evidence", "drop"),
    ("empty_refuted_by", "refuted_by", ""),
    ("empty_safe_check", "safe_check", ""),
    ("empty_command", "command", ""),
    ("empty_evidence_list", "evidence", []),
    ("null_command", "command", None),
]


@pytest.mark.parametrize(
    "field,value", [(f, v) for _, f, v in VALIDATE_MISSING],
    ids=[n for n, _, _ in VALIDATE_MISSING],
)
def test_validate_rejects_missing_mandatory(field, value):
    h = _valid()
    if value == "drop":
        del h[field]
    else:
        h[field] = value
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == field


# AC: reject if observed carries interpretation or inference has no bridge
# (inline validate_reasoning)
def test_validate_rejects_observed_interpretation():
    h = _valid()
    h["razonamiento"]["observed"].append(
        {"kind": "interpretation", "text": "host is probably a jump box",
         "src": "analyst", "timestamp": "2026-11-30T10:01:00Z"}
    )
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "razonamiento.observed"


def test_validate_rejects_observed_without_fact_kind():
    h = _valid()
    del h["razonamiento"]["observed"][0]["kind"]
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "razonamiento.observed"


@pytest.mark.parametrize("bridge", [None, "", "drop"], ids=["null", "empty", "absent"])
def test_validate_rejects_inference_without_bridge(bridge):
    h = _valid()
    h["razonamiento"]["inference"] = ["eth1 reaches internal management VLAN"]
    if bridge == "drop":
        del h["razonamiento"]["bridging_assumption"]
    else:
        h["razonamiento"]["bridging_assumption"] = bridge
    with pytest.raises(ValidationError) as exc:
        validate_hypothesis(h)
    assert exc.value.field == "razonamiento.bridging_assumption"


def test_validate_accepts_inference_with_bridge():
    h = _valid()
    h["razonamiento"]["inference"] = ["eth1 reaches internal management VLAN"]
    h["razonamiento"]["bridging_assumption"] = "routes on eth1 are not blackholed"
    h["razonamiento"]["bridge_strength"] = "medium"
    validate_hypothesis(h)


def test_validate_does_not_mutate_input():
    h = _valid()
    snapshot = copy.deepcopy(h)
    validate_hypothesis(h)
    assert h == snapshot
