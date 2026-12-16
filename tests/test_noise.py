"""--noise quiet leaves the run passive (SPEC 15)."""
from egress import app, pipeline
from egress.collect.transport import Response
from egress.state import Machine


def _machine():
    machine = Machine(confirm=True)
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    machine.force = True
    return machine


def test_quiet_sends_no_packet_and_says_so(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, '<a href="/api/x">a</a>')

    machine = _machine()
    result = app.run("https://dmz.example/", machine=machine, transport=transport,
                     fmt="json", color=False, noise="quiet")
    assert machine.requests_directed == 0
    assert machine.packets >= 1  # the passive phase does send packets
    assert result.data["header"]["noise"] == "quiet"
    assert result.data["header"]["forensic"] == "none"


def test_normal_is_the_default(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, '<a href="/api/x">a</a>')

    machine = _machine()
    result = app.run("https://dmz.example/", machine=machine, transport=transport,
                     fmt="json", color=False)
    assert result.data["header"]["noise"] == "normal"



def test_a_declared_budget_is_a_total_ceiling(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, "<html></html>")

    machine = _machine()
    machine.budget = 1
    machine.budget_given = True
    app.run("http://dmz.example/", machine=machine, transport=transport,
            fmt="json", color=False)
    assert machine.requests_directed <= 1
    assert machine.admitted <= 1



def test_without_a_budget_the_posture_keeps_its_packets(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, "<html></html>")

    machine = _machine()
    machine.budget_given = False
    app.run("http://dmz.example/", machine=machine, transport=transport,
            fmt="json", color=False)
    assert machine.requests_directed >= 2
