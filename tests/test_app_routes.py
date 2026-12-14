"""Route execution: a live path confirms, a 404 does not (issue #50)."""
from types import SimpleNamespace

from egress import app
from egress.model.observation import Observation
from egress.plan.budget import Budget, Profile


def _hypothesis(ident="h1", kind="api_base", url="http://x/api"):
    return {
        "id": ident,
        "kind": kind,
        "url": url,
        "evidence": [{"executed": False}],
        "interest_inputs": {"base": 30, "has_direct_observation": False},
        "interest": 30,
        "has_direct_observation": False,
        "heuristic_only": True,
        "alternatives_unresolved": 0,
        "veracity": "V1",
        "tier": "candidate",
    }


def _observation(ident="h1"):
    return Observation(
        id=ident, kind="api_base", weight="supporting", ruled_out=False,
        executed=False, source="s", source_strength="weak", basis="observed",
    )


def _budget():
    return Budget(Profile("t", 10, 3, 20, 8, 60), confirm=True, hard_cap=10)


def _machine():
    return SimpleNamespace(clock=lambda: 0.0)


def _call(hypotheses, transport, degraded, recon=None):
    return app._routes(
        hypotheses, _machine(), _budget(), transport, [_observation(h["id"]) for h in hypotheses],
        SimpleNamespace(level="low"), degraded, recon,
    )


def test_a_401_confirms_the_route():
    hypotheses = [_hypothesis()]
    degraded = []
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=401, body="{}"), degraded)
    assert hits == 1
    assert hypotheses[0]["has_direct_observation"] is True
    assert any("exists behind auth" in item for item in degraded)


def test_a_404_does_not_confirm():
    hypotheses = [_hypothesis()]
    degraded = []
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=404, body="x"), degraded)
    assert hits == 0
    assert hypotheses[0]["veracity"] == "V0"
    assert hypotheses[0]["tier"] == "candidate"
    assert hypotheses[0]["has_direct_observation"] is True
    assert any("status 404" in item for item in degraded)


def test_the_catch_all_body_does_not_confirm():
    hypotheses = [_hypothesis()]
    degraded = []
    recon = SimpleNamespace(not_found=[SimpleNamespace(body="same")])
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=200, body="same"), degraded, recon)
    assert hits == 0
    assert any("catch-all" in item for item in degraded)


def test_a_dead_route_does_not_stop_the_next():
    hypotheses = [_hypothesis("h1"), _hypothesis("h2")]
    degraded = []

    def transport(url):
        if "h1" in url:
            raise OSError("down")
        return SimpleNamespace(status=200, body="fresh")

    hypotheses[0]["url"] = "http://x/h1"
    hypotheses[1]["url"] = "http://x/h2"
    assert _call(hypotheses, transport, degraded) == 1

def test_a_refuted_route_never_reaches_the_partition(monkeypatch):
    from egress import pipeline
    from egress.collect.transport import Response
    from egress.state import Machine

    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: "203.0.113.10")
    monkeypatch.setattr(app.probe_connect, "scan", lambda *a, **k: ((), ()))

    pages = {
        "https://dmz.example/sitemap.xml": Response("", 200, {}, '<a href="/dead">x</a>'),
    }

    def transport(url):
        if url.endswith("/egress-404-baseline"):
            return Response(url, 404, {}, "nf")
        return pages.get(url, Response(url, 200 if url == "https://dmz.example/" else 404,
                                       {}, "<html></html>" if url.endswith("/") else "nf"))

    captured = {}
    real = app.partition

    def spy(items):
        captured["items"] = list(items)
        return real(items)

    monkeypatch.setattr(app, "partition", spy)
    machine = Machine(confirm=True, budget=10, is_root=True, iface="eth0", has_route=True)
    app.run("https://dmz.example/", machine=machine, transport=transport, fmt="json",
            color=False)
    assert captured["items"]
    assert all(row["veracity"] != "V0" for row in captured["items"])


def test_a_403_is_not_confirmed_as_a_route():
    hypotheses = [_hypothesis()]
    degraded = []
    hits = _call(hypotheses, lambda url: SimpleNamespace(status=403, body="no"), degraded)
    assert hits == 0
    assert hypotheses[0]["has_direct_observation"] is False
    assert any("WAF or an ACL" in item for item in degraded)


def test_an_out_of_scope_route_is_not_probed():
    hypotheses = [_hypothesis()]
    machine = _machine()
    machine.scope = ("other.test",)
    degraded = []
    def never(url):
        raise AssertionError("probed")
    hits = app._routes(
        hypotheses, machine, _budget(), never, [_observation("h1")],
        SimpleNamespace(level="low"), degraded, None,
    )
    assert hits == 0
    assert any("out of scope" in item for item in degraded)


def test_posture_does_not_run_out_of_scope():
    hypotheses = [_hypothesis()]
    hypotheses[0]["kind"] = "https_redirect_absent"
    hypotheses[0]["url"] = "https://dmz.example/"
    machine = _machine()
    machine.scope = ("other.test",)
    degraded = []
    def never(url, *a, **k):
        raise AssertionError("probed")
    hits = app._posture(
        hypotheses, machine, _budget(), never, [_observation("h1")],
        SimpleNamespace(level="low"), degraded,
    )
    assert hits == 0
    assert any("out of scope" in item for item in degraded)


def test_gambles_do_not_run_out_of_scope():
    machine = _machine()
    machine.scope = ("other.test",)
    degraded = []
    def never(url, *a, **k):
        raise AssertionError("probed")
    hits = app._gambles(
        [{"id": "g1", "path": "/.git/HEAD"}], machine, "https://dmz.example/",
        never, [], [], SimpleNamespace(level="low"), degraded,
    )
    assert hits == 0
    assert any("out of scope" in item for item in degraded)


def test_a_callback_confirms_the_crossing():
    class FakeListener:
        def __init__(self):
            self.seen = []

        def url(self, token):
            return f"http://10.0.0.9:9000/{token}"

    listener = FakeListener()
    machine = _machine()
    machine.listener = listener
    hypotheses = [_hypothesis()]
    hypotheses[0]["kind"] = "ssrf_param"
    hypotheses[0]["url"] = "https://dmz.example/?next=https://egress.invalid/x"

    def transport(url, *a, **k):
        last = url.rsplit("/", 1)[-1]
        if last and last != "x":
            listener.seen.append("/" + last)
        return SimpleNamespace(status=200, body="")

    degraded = []
    hits = app._posture(
        hypotheses, machine, _budget(), transport, [_observation("h1")],
        SimpleNamespace(level="low"), degraded,
    )
    assert hits == 1
    assert hypotheses[0]["has_direct_observation"] is True


def test_without_a_callback_the_crossing_is_not_confirmed():
    class FakeListener:
        def __init__(self):
            self.seen = []

        def url(self, token):
            return f"http://10.0.0.9:9000/{token}"

    machine = _machine()
    machine.listener = FakeListener()
    hypotheses = [_hypothesis()]
    hypotheses[0]["kind"] = "ssrf_param"
    hypotheses[0]["url"] = "https://dmz.example/?next=https://egress.invalid/x"
    degraded = []
    hits = app._posture(
        hypotheses, machine, _budget(),
        lambda url, *a, **k: SimpleNamespace(status=200, body=""),
        [_observation("h1")], SimpleNamespace(level="low"), degraded,
    )
    assert hits == 0
    assert any("did not call back" in item for item in degraded)


def test_a_timing_note_compares_an_internal_host_with_a_dead_one():
    class FakeListener:
        def __init__(self):
            self.seen = []

        def url(self, token):
            return f"http://10.0.0.9:9000/{token}"

    listener = FakeListener()
    machine = _machine()
    machine.listener = listener
    machine.internal = "10.0.0.20:8080"
    hypotheses = [_hypothesis()]
    hypotheses[0]["kind"] = "ssrf_param"
    hypotheses[0]["url"] = "https://dmz.example/?next=https://egress.invalid/x"

    def transport(url, *a, **k):
        last = url.rsplit("/", 1)[-1]
        if last and last != "x" and "192.0.2.1" not in url:
            listener.seen.append("/" + last)
        return SimpleNamespace(status=200, body="")

    degraded = []
    hits = app._posture(
        hypotheses, machine, _budget(), transport, [_observation("h1")],
        SimpleNamespace(level="low"), degraded,
    )
    assert hits == 1
    assert any("timing:" in item for item in degraded)
    assert any("10.0.0.20:8080" in item for item in degraded)
