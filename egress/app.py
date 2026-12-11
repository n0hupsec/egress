"""Application wiring for ticket 07a (SPEC §6, §16, §20, §23).

run(url, *, machine, transport, fmt, color) walks the state machine end to end:

    INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> OBSERVE_HOST -> ANALYZE ->
    PLAN -> PROBE -> SELECT -> REPORT -> EXIT

Report-only is the default: enter_probe() jumps straight to SELECT unless
--confirm is set and budget remains. The transport is a test double in 07a;
load_transport("fake") resolves it from tests/fixtures at call time so no
module under egress/ imports tests/ at import time. --all is accepted by the
CLI and ignored here.
"""
import importlib.util
from dataclasses import replace
from pathlib import Path

from egress import guards
from egress.model.hypothesis import Hypothesis
from egress.plan.order import order_hypotheses
from egress.plan.validate import validate_hypothesis
from egress.report.partition import partition
from egress.report.render import render

DEFAULT_TIMESTAMP = "2026-12-11T00:00:00Z"


def load_transport(name):
    """Return the transport named by --transport.

    The fake is a test double living in tests/fixtures; it is loaded lazily so
    the package itself never imports the test tree. The real transport is 07b,
    so an unavailable transport is an unclassified runtime failure (exit 1).
    """
    if name == "fake":
        root = Path(__file__).resolve().parent.parent
        path = root / "tests" / "fixtures" / "e2e_transport.py"
        spec = importlib.util.spec_from_file_location("_egress_e2e_transport", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load fake transport from {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.FakeTransport()
    if name == "real":
        raise RuntimeError("real transport is out of scope for ticket 07a")
    raise RuntimeError(f"unknown transport {name!r}")


def _main_eligible(item):
    """Mirror of the §3 partition rule, used only to set the tier pre-validate."""
    return (
        bool(item.get("has_direct_observation"))
        and int(item.get("alternatives_unresolved", 0) or 0) == 0
        and not item.get("heuristic_only", False)
    )


def _p(observation):
    raw = observation.get("p") or {}
    return {
        "via": float(raw.get("via", 0.0) or 0.0),
        "service": float(raw.get("service", 0.0) or 0.0),
        "cred": float(raw.get("cred", 0.0) or 0.0),
    }


def _hypothesis_from_observation(observation, ip, index):
    """Build one complete §16 hypothesis from one transport observation."""
    obs_id = str(observation.get("id") or f"obs-{index}")
    kind = observation.get("kind") or "port_state"
    eligible = _main_eligible(observation)

    hypothesis: Hypothesis = {
        "id": obs_id,
        "class": str(observation.get("class") or "B"),
        "source": str(observation.get("source") or "transport:analyze"),
        "target": str(observation.get("target") or ip),
        "proto": str(observation.get("proto") or "tcp"),
        "role": str(observation.get("role") or "unknown"),
        "evidence": [
            {
                "id": f"ev-{obs_id}",
                "kind": kind,
                "weight": observation.get("weight") or "supporting",
                "ruled_out": True,
            }
        ],
        "hypothesis": str(
            observation.get("hypothesis")
            or f"observation {obs_id} may indicate an internal crossing"
        ),
        "assumptions": list(observation.get("assumptions") or []),
        "refuted_by": str(
            observation.get("refuted_by")
            or "a direct lab re-check contradicts the observation"
        ),
        "safe_check": str(
            observation.get("safe_check")
            or "single read-only check from the isolated lab"
        ),
        "command": str(observation.get("command") or f"nc -vz {ip} 22"),
        "needs_env": "direct",
        "p": _p(observation),
        "confidence": str(observation.get("confidence") or "low"),
        "veracity": str(observation.get("veracity") or "unknown"),
        "interest": int(observation.get("interest", 0) or 0),
        "cost": dict(observation.get("cost") or {"packets": 0}),
        "blast_radius": str(observation.get("blast_radius") or "low"),
        "requires": list(observation.get("requires") or []),
        "order": index,
        "status": "proposed",
        "razonamiento": {
            "observed": [
                {
                    "kind": "fact",
                    "text": str(
                        observation.get("observation")
                        or observation.get("hypothesis")
                        or obs_id
                    ),
                    "src": str(observation.get("src") or "transport:analyze"),
                    "timestamp": str(
                        observation.get("observed_at") or DEFAULT_TIMESTAMP
                    ),
                }
            ],
            "inference": [],
            "bridging_assumption": None,
            "bridge_strength": None,
            "what_would_change_it": {"downgrade": "", "upgrade": ""},
            "open_questions": [],
        },
        "tier": "main" if eligible else "candidate",
        # Partition/render inputs (not part of the §16 TypedDict).
        "has_direct_observation": bool(
            observation.get("has_direct_observation")
        ),
        "heuristic_only": bool(observation.get("heuristic_only")),
        "alternatives_unresolved": int(
            observation.get("alternatives_unresolved", 0) or 0
        ),
        "signal": observation.get("signal"),
    }
    if not eligible:
        hypothesis["why_unverified"] = str(
            observation.get("why_unverified")
            or "no direct observation with every alternative ruled out"
        )
        hypothesis["promote_if"] = str(
            observation.get("promote_if")
            or "a direct observation confirms the hypothesis"
        )
    return hypothesis


def _with_thin_notice(result, notice):
    """Attach the SPEC ?23 thin-main notice to an already rendered report."""
    if result.fmt == "json":
        return replace(result, data={**result.data, "notice": notice})
    return replace(result, text=f"{result.text}\n\n{notice}")


def run(url, *, machine, transport, fmt, color):
    """Walk the state machine and return the RenderResult.

    The report is emitted without --confirm; PROBE is entered only when the
    machine is confirmed and has budget. SELECT's viability guard is enforced
    on the report-only path too, because enter_probe() jumps there directly.
    """
    machine._go("RECON_EXT")
    ip = transport.resolve(url)

    machine._go("RESOLVE")
    machine._go("CLASSIFY")

    machine.observe_host()
    observations = transport.analyze(url, ip)
    machine._go("ANALYZE")

    hypotheses = [
        _hypothesis_from_observation(observation, ip, index)
        for index, observation in enumerate(observations)
    ]
    for hypothesis in hypotheses:
        validate_hypothesis(hypothesis)
    ordered = order_hypotheses(hypotheses)
    parts = partition(ordered)

    machine._go("PLAN")
    if not machine.confirm or machine.budget <= 0:
        # enter_probe() jumps to SELECT without running its guard.
        guards.ensure_select_viable(ordered, machine.force)
    machine.enter_probe([])
    if machine.state == "PROBE":
        machine.select(ordered)

    machine._go("REPORT")
    result = render(parts.main, parts.candidates, fmt=fmt, color=color)
    if result is not None and parts.thin:
        result = _with_thin_notice(result, parts.notice)
    machine.set_report(result)
    machine.exit()
    return result