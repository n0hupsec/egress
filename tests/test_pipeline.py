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
    machine = SimpleNamespace(confirm=False, profile="onprem_ngfw", gambles=True)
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


def test_the_candidate_carries_its_value():
    from egress.analyze.extract import Finding
    raws = pipeline.raw_hypotheses([Finding("js_endpoint", "/api/x", "u")], "10.0.0.1")
    assert raws[0]["value"] == "/api/x"

def test_a_declared_finding_keeps_its_static_into_the_row():
    from egress import pipeline
    from egress.analyze import Finding

    finding = Finding(
        "js_endpoint", "https://a.example/security", "https://a.example/security.txt",
        1, "https://a.example/security.txt",
    )
    raw = pipeline.raw_hypotheses([finding], "203.0.113.9")[0]
    assert raw["declared"] == "https://a.example/security.txt"
    assert raw["source"] == "https://a.example/security.txt"


def test_the_hypothesis_carries_the_declaring_static():
    from types import SimpleNamespace

    from egress import pipeline
    from egress.analyze import Finding
    from egress.app import _hypothesis
    from egress.model.observation import Observation

    finding = Finding(
        "js_endpoint", "https://a.example/security", "https://a.example/security.txt",
        1, "https://a.example/security.txt",
    )
    raw = pipeline.raw_hypotheses([finding], "203.0.113.9")[0]
    obs = Observation(
        id="obs-1", kind="js_endpoint", weight="supporting", ruled_out=False,
        executed=False, source=raw["source"], source_strength="weak", basis="inference",
    )
    built = _hypothesis(
        raw, obs, "203.0.113.9", 0, "2026-01-01T00:00:00Z", SimpleNamespace(level="low")
    )
    assert built["declared"] == "https://a.example/security.txt"

def test_a_declared_row_weighs_less_than_a_called_route():
    from egress import pipeline
    from egress.analyze import Finding

    called = pipeline.raw_hypotheses([Finding("js_endpoint", "/api/v1/users")], "203.0.113.9")[0]
    static = "https://a.example/sitemap.xml"
    declared = pipeline.raw_hypotheses(
        [Finding("js_endpoint", "/api/v1/users", static, 1, static)], "203.0.113.9"
    )[0]
    assert called["base"] == 20
    assert declared["base"] == 12

def test_an_auth_path_outranks_a_plain_page():
    from egress.pipeline import _interest_inputs as inputs

    page = inputs("js_endpoint", "/contacto")
    auth = inputs("js_endpoint", "/api/auth")
    assert page["base"] < auth["base"]


def test_an_api_document_outranks_a_plain_page():
    from egress.pipeline import _interest_inputs as inputs

    page = inputs("js_endpoint", "/contacto")
    spec = inputs("js_endpoint", "/openapi.json")
    assert page["base"] < spec["base"]


def test_a_robots_entry_is_a_hint_and_weighs_below_a_real_route():
    from egress.pipeline import _interest_inputs as inputs

    entry = inputs("disallowed_path", "/admin")
    plain = inputs("js_endpoint", "/s.js")
    assert entry["base"] < plain["base"]
    assert entry["signal"] == "preauth"


def test_the_boost_is_capped_and_the_declared_discount_still_applies():
    from egress.pipeline import _interest_inputs as inputs

    assert inputs("js_endpoint", "/api/oauth/token")["base"] <= 40
    static = "https://a.example/sitemap.xml"
    assert inputs("js_endpoint", "/api/auth", 1, static)["base"] == 18

# An external origin is not behind the DMZ: it may be a real call the page makes,
# but it says nothing about the interior, so it sinks below the target's own paths.
def test_an_external_origin_weighs_below_a_same_host_path():
    from egress.pipeline import _interest_inputs as inputs, _is_external as external

    target = "http://localhost:4200/"
    outside = "https://dog.ceo/api/breeds/image/random"
    assert external(outside, target) is True
    local = inputs("api_base", "http://localhost:8080/api/ofertas")
    far = inputs("api_base", outside, 1, "", external(outside, target))
    assert far["base"] < local["base"]


def test_the_targets_own_origin_is_not_external():
    from egress.pipeline import _is_external as external

    assert external("https://n0hupsec.github.io/app.js", "http://n0hupsec.github.io") is False


def test_private_and_unqualified_values_are_not_external():
    from egress.pipeline import _is_external as external

    assert external("http://localhost:8080/api/ofertas", "http://localhost:4200/") is False
    assert external("http://db01.corp.local/x", "http://a.example/") is False
    assert external("http://10.0.0.5/x", "http://a.example/") is False
    assert external("/admin") is False


def test_an_external_value_says_so_in_its_observation():
    from egress.analyze import Finding
    from egress import pipeline

    finding = Finding("api_base", "https://dog.ceo/api/breeds/image/random", "http://a.example/")
    raw = pipeline.raw_hypotheses([finding], "203.0.113.9")[0]
    assert "not behind the DMZ" in raw["observation"]