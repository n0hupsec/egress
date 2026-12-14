"""Ticket 13 - pipeline stages, hypothesis mapping and app wiring."""
from types import SimpleNamespace

import pytest

from egress import app, pipeline
from egress.collect.transport import Response
from egress.state import Machine

BASE = "https://dmz.example"
IP = "203.0.113.10"


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.pages.get(url, Response(url, 404, {}, ""))


def _page(body="", headers=None):
    return Response("", 200, headers or {}, body)


def _transport(**bodies):
    pages = {}
    for path in ("/robots.txt", "/sitemap.xml"):
        value = bodies.get(path, "")
        pages[BASE + path] = value if isinstance(value, Response) else _page(value)
    return Fake(pages)


def _machine(**overrides):
    machine = Machine()
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    for key, value in overrides.items():
        setattr(machine, key, value)
    return machine


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: IP)


# --- acceptance 1: resolution and recon ------------------------------------
def test_collect_resolves_and_reads_the_visitor_paths():
    transport = _transport(**{"/robots.txt": "Disallow: /admin\n"})
    stages = pipeline.collect(BASE, transport)
    assert stages.ip == IP
    assert stages.recon.disallow == ["/admin"]
    assert transport.calls[1] == BASE + "/robots.txt"


# --- acceptance 3 and 4: mapping to hypotheses -----------------------------
def test_internal_hostname_becomes_class_a():
    transport = _transport(**{"/sitemap.xml": '<script>var h="db01";</script>'})
    stages = pipeline.collect(BASE, transport)
    raws = pipeline.raw_hypotheses(stages.findings, stages.ip)
    assert any(raw["class"] == "A" and "db01" in raw["observation"] for raw in raws)


def test_endpoint_becomes_class_b_with_a_command():
    transport = _transport(**{"/sitemap.xml": '<a href="/api/v1/users">x</a>'})
    stages = pipeline.collect(BASE, transport)
    raws = pipeline.raw_hypotheses(stages.findings, stages.ip)
    assert any(raw["class"] == "B" for raw in raws)
    assert all(raw["command"] for raw in raws)


def test_every_hypothesis_carries_command_and_evidence():
    transport = _transport(**{"/sitemap.xml": '<a href="/admin/x">x</a>'})
    stages = pipeline.collect(BASE, transport)
    for raw in pipeline.raw_hypotheses(stages.findings, stages.ip):
        assert raw["command"] and raw["observation"] and raw["hypothesis"]


def test_xss_indicated_is_reported_as_a_finding():
    body = (
        '<form><input type="password" name="n"></form>'
        '<script>document.getElementById("o").innerHTML = n;</script>'
    )
    stages = pipeline.collect(BASE, _transport(**{"/sitemap.xml": body}))
    assert any(finding.kind == "xss_indicated" for finding in stages.findings)


# --- acceptance 6: legacy dict path still works ----------------------------
def test_app_runs_through_the_pipeline():
    transport = _transport(**{"/sitemap.xml": '<a href="/api/v1/users">x</a>'})
    result = app.run(BASE, machine=_machine(), transport=transport, fmt="json", color=False)
    assert result.data["header"]["ip"] == IP
    assert result.data["main"] or result.data["candidates"]


def test_cf_ray_is_an_edge_signal():
    transport = _transport(**{"/sitemap.xml": _page("<html></html>", {"cf-ray": "abc"})})
    stages = pipeline.collect(BASE, transport)
    assert "cf_ray_header" in pipeline.signals(stages.recon, stages.ip)


# --- acceptance 5: plan carries ports and gambles --------------------------
def test_actions_carry_affects_and_gambles():
    machine = SimpleNamespace(confirm=False, profile="onprem_ngfw")
    actions = app._actions([{"id": "h1", "role": "web", "kind": "api_base"}], machine)
    assert any(action["id"].startswith("probe-") for action in actions)
    assert any(action["id"].startswith("gamble-") for action in actions)
    assert all(action["affects"] == ["h1"] for action in actions if "path" in action)


def test_unknown_role_limits_the_port_plan_to_six():
    machine = SimpleNamespace(confirm=False, profile="cloud")
    actions = app._actions([{"id": "h1", "role": "unknown"}], machine)
    assert len([a for a in actions if a["id"].startswith("probe-")]) == 6


def test_cloud_profile_adds_no_gambles():
    machine = SimpleNamespace(confirm=False, profile="cloud")
    actions = app._actions([{"id": "h1", "role": "web"}], machine)
    assert not [a for a in actions if a["id"].startswith("gamble-")]
def test_internal_hostname_survives_validation():
    transport = _transport(**{"/sitemap.xml": '<script>var h="db01";</script>'})
    result = app.run(BASE, machine=_machine(), transport=transport, fmt="json", color=False)
    assert any("db01" in str(row) for row in result.data["candidates"])


def test_a_hostname_alone_does_not_make_the_topology_a():
    transport = _transport(**{"/sitemap.xml": '<script>var h="db01";</script>'})
    stages = pipeline.collect(BASE, transport)
    assert stages.topology.klass != "A"


def test_the_candidate_carries_its_value():
    from egress.analyze.extract import Finding
    raws = pipeline.raw_hypotheses([Finding("js_endpoint", "/api/x", "u")], "10.0.0.1")
    assert raws[0]["value"] == "/api/x"
