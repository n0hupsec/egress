"""A row that fails validation must not cost the report (SPEC 3, 16, 23)."""


import egress.app as app
from egress.fixtures.fake import FakeTransport
from egress.plan.validate import ValidationError
from egress.state import Machine

URL = "https://dmz.example"


def _fake_transport():
    return FakeTransport()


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


def test_a_redirect_to_another_host_is_named():
    from types import SimpleNamespace

    degraded = []
    app._offscope(
        "http://dmz.example/a",
        SimpleNamespace(url="http://cdn.example/a"),
        "h1",
        degraded,
    )
    assert degraded == ["h1: redirect off-scope to cdn.example"]


def test_a_same_host_redirect_is_not_named():
    from types import SimpleNamespace

    degraded = []
    off = app._offscope(
        "http://dmz.example/a",
        SimpleNamespace(url="http://dmz.example/b"),
        "h2",
        degraded,
    )
    assert off is False
    assert degraded == []
