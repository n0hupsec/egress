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
    assert machine.packets == 0
    assert result.data["header"]["noise"] == "quiet"


def test_normal_is_the_default(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, '<a href="/api/x">a</a>')

    machine = _machine()
    result = app.run("https://dmz.example/", machine=machine, transport=transport,
                     fmt="json", color=False)
    assert result.data["header"]["noise"] == "normal"



def test_the_directed_checks_have_their_own_packets(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        return Response(url, 200, {}, "<html></html>")

    machine = _machine()
    machine.budget = 1
    machine.budget_given = True
    app.run("http://dmz.example/", machine=machine, transport=transport,
            fmt="json", color=False)
    assert machine.requests_directed >= 2
    assert machine.admitted <= 1

