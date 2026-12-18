"""Regression tests for the audit fixes: external interest, CDN cache, SSRF listener, scan rng."""
import random
from types import SimpleNamespace

from egress import app
from egress.infer import cdn
from egress.model.interest import compute_interest
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile


def test_interest_applies_external_penalty():
    raw = {"url": "https://dog.ceo/api/breeds/image/random", "base": 30}
    hp = SimpleNamespace(level="low")
    target = "http://localhost:4200/"
    inputs = app._interest_inputs(raw, hp, target)
    assert inputs["external"] is True
    assert app._interest(raw, hp, target) == compute_interest(inputs)
    assert app._interest(raw, hp, target) < app._interest(raw, hp, "")


def test_cdn_cache_is_per_path(tmp_path):
    f = tmp_path / "cdn.yaml"
    f.write_text("test:\n  - 9.9.9.0/24\n", encoding="utf-8")
    assert cdn.is_cdn("9.9.9.5", path=f) is True
    assert cdn.is_cdn("104.16.1.1") is True
    assert cdn.is_cdn("9.9.9.5") is False
    assert cdn.is_cdn("104.16.1.1", path=f) is False


def test_degraded_listener_is_not_used():
    class L:
        note = "listen on port 443 needs privilege"
        seen = []

        def url(self, token):
            return f"http://10.0.0.9:0/{token}"

    hyp = {
        "id": "h1", "kind": "ssrf_param",
        "url": "http://localhost:4200/?next=https://egress.invalid/x",
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }
    machine = SimpleNamespace(clock=lambda: 0.0, listener=L(), internal="", scope=())
    calls = []

    def transport(url, *a, **k):
        calls.append(url)
        return SimpleNamespace(status=200, body="")

    obs = Observation(
        id="h1", kind="ssrf_param", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )
    budget = Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10)
    degraded = []
    hits = app._posture(
        [hyp], machine, budget, transport, [obs], SimpleNamespace(level="low"),
        degraded, target="http://localhost:4200/",
    )
    assert hits == 0
    assert all(":0/" not in u for u in calls)
    assert any("listener degraded" in d for d in degraded)


def test_scan_order_uses_injected_rng(monkeypatch):
    seen = {}

    def fake_scan(entries, host, budget, **kwargs):
        seen["ports"] = [entry.port for entry in entries]
        return (), ()

    monkeypatch.setattr(app.probe_connect, "scan", fake_scan)

    def machine():
        return SimpleNamespace(
            clock=lambda: 0.0, confirm=True, profile="onprem_ngfw",
            scan_timeout=0.1, scan_rate=1000.0, jitter=(0.0, 0.0),
            blocked=False, open_ports=(), port_packets=0,
            spent=0, admitted=0, rng=random.Random(7),
        )

    app._scan_ports(machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    first = list(seen["ports"])
    app._scan_ports(machine(), "10.0.0.1", [], SimpleNamespace(level="low"))
    second = list(seen["ports"])
    assert first == second


def test_run_docstring_lists_new_args():
    doc = app.__doc__ or ""
    assert "sources_transport" in doc
    assert "noise" in doc
