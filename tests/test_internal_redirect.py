"""F4.1/F4.4: an internal redirect is followed and analyzed, never probed."""
from types import SimpleNamespace

from egress import app, pipeline
from egress.collect import recon
from egress.collect.transport import Response
from egress.plan.budget import Budget, Profile

BASE = "https://dmz.example"
INTERNAL = "http://sso.corp.local/login"


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.pages.get(url, Response(url, 404, {}, ""))


def test_an_internal_redirect_is_followed_and_recorded():
    fake = Fake({BASE + "/robots.txt": Response(INTERNAL, 200, {}, "body")})
    result = recon.visitor(fake, BASE, max_pages=1)
    assert INTERNAL in result.internal_redirects
    assert any(page.url == INTERNAL for page in result.pages)
    assert result.out_of_scope == []


def test_a_public_redirect_is_still_out_of_scope():
    fake = Fake({BASE + "/robots.txt": Response("https://otro.example/x", 302, {}, "")})
    result = recon.visitor(fake, BASE, max_pages=1)
    assert result.internal_redirects == []
    assert "https://otro.example/x" in result.out_of_scope


def test_the_internal_body_is_analyzed_with_its_own_source(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: "203.0.113.10")

    def transport(url):
        if url.endswith("/robots.txt"):
            return Response(INTERNAL, 200, {}, '<a href="http://db.corp.local/">x</a>')
        return Response(url, 404, {}, "")

    stages = pipeline.collect(BASE, transport)
    assert any(page.url == INTERNAL for page in stages.recon.pages)
    assert any(f.source == INTERNAL for f in stages.findings)


def test_an_internal_route_is_not_probed_out_of_scope():
    hypothesis = {
        "id": "h1", "kind": "api_base", "url": INTERNAL + "/api",
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30, "has_direct_observation": False, "heuristic_only": True,
        "alternatives_unresolved": 0, "veracity": "V1", "tier": "candidate",
    }
    machine = SimpleNamespace(clock=lambda: 0.0, scope=("a.example",))
    degraded = []

    def never(url):
        raise AssertionError("probed")

    hits = app._routes(
        [hypothesis], machine,
        Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10),
        never, [], SimpleNamespace(level="low"), degraded, None,
    )
    assert hits == 0
    assert any("out of scope" in item for item in degraded)
