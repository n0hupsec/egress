"""A catch-all 200 must not confirm a gamble (SPEC 14, 21)."""

import pytest

import egress.app as app
import egress.pipeline as pipeline
from egress.collect.transport import Response
from egress.state import Machine

URL = "https://dmz.example/"
IP = "203.0.113.10"
BODY = "<html>host: jump</html>"


class CatchAll:
    def __call__(self, url):
        return Response(url, 200, {}, BODY)


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: IP)
    monkeypatch.setattr(app.probe_connect, "scan", lambda *a, **k: ((), ()))


def _machine():
    machine = Machine(confirm=True, budget=6)
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    machine.profile = "onprem_ngfw"
    machine.gambles = True
    return machine


def test_a_catch_all_gamble_is_reported_and_not_confirmed():
    result = app.run(
        URL, machine=_machine(), transport=CatchAll(), fmt="json", color=False
    )
    warnings = result.data["degraded"]
    assert any("catch-all 200" in warning for warning in warnings)
    assert not result.data["main"]
    for row in result.data["candidates"]:
        assert row["veracity"] in ("unknown", "V1")
        assert row["why_unverified"]
