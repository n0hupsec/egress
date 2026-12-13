"""A row that fails validation must not cost the report (SPEC 3, 16, 23)."""
import importlib.util
from pathlib import Path

import egress.app as app
from egress.plan.validate import ValidationError
from egress.state import Machine

URL = "https://dmz.example"
FIX = Path(__file__).parent / "fixtures"


def _fake_transport():
    spec = importlib.util.spec_from_file_location("e2e_transport", FIX / "e2e_transport.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.FakeTransport()


def _machine():
    machine = Machine(confirm=False, budget=10)
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    return machine


def test_a_row_that_fails_validation_degrades_instead_of_aborting(monkeypatch):
    real = app.validate_hypothesis

    def flaky(hypothesis):
        if not hypothesis.get("has_direct_observation"):
            raise ValidationError("boom")
        return real(hypothesis)

    monkeypatch.setattr(app, "validate_hypothesis", flaky)
    result = app.run(
        URL, machine=_machine(), transport=_fake_transport(), fmt="json", color=False
    )
    candidates = result.data["candidates"]
    assert any(row["why_unverified"] == "failed validation" for row in candidates)
    assert all(row.get("promote_if") for row in candidates)
    assert result.data["main"]
