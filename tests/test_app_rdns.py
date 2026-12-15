"""Ticket 18 - reads and rDNS inside OBSERVE_HOST."""
from egress import app, pipeline
from egress.collect.reads.types import Neighbour, ReadBatch, ReadEntry, ResolvConf
from egress.collect.transport import Response
from egress.state import Machine

BASE = "https://dmz.example"


def _machine(root=True):
    machine = Machine()
    machine.is_root = root
    machine.iface = "eth0"
    machine.has_route = True
    return machine


def _neighbour(address):
    return Neighbour(ip=address, mac="aa:bb:cc:dd:ee:01", iface="eth0", flags="0x2")


def _batch(neighbours=(), resolv=None):
    return ReadBatch((
        ReadEntry("id", True, False, "", None),
        ReadEntry("neigh", True, False, "", tuple(neighbours)),
        ReadEntry("resolv", True, False, "", resolv),
    ))


def _transport():
    pages = {
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, '<a href="/api/v1">x</a>'),
    }
    return lambda url: pages.get(url, Response(url, 404, {}, ""))


def _run(monkeypatch, reads=None, resolver=None, root=True):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")
    return app.run(
        BASE,
        machine=_machine(root),
        transport=_transport(),
        fmt="json",
        color=False,
        reads=reads,
        rdns_resolver=resolver,
    )


def _rdns_ids(result):
    return [row["id"] for row in result.data["candidates"] if row["id"].startswith("h-rdns")]


# --- acceptance 1: no reads transport, no batch ---------------------------
def test_without_reads_the_batch_does_not_run(monkeypatch):
    calls = []
    monkeypatch.setattr(app.reads_mod, "run", lambda *a, **k: calls.append(1))
    _run(monkeypatch)
    assert calls == []


# --- acceptance 2: the batch runs exactly once ---------------------------
def test_with_reads_the_batch_runs_once(monkeypatch):
    calls = []
    monkeypatch.setattr(app.reads_mod, "run", lambda *a, **k: calls.append(1) or _batch())
    _run(monkeypatch, reads=lambda script: "")
    assert calls == [1]


# --- acceptance 3: a resolved private neighbour becomes an A hypothesis ---
def test_private_neighbour_becomes_a_hypothesis(monkeypatch):
    resolv = ResolvConf((), ("corp.example",), ())
    monkeypatch.setattr(
        app.reads_mod, "run", lambda *a, **k: _batch([_neighbour("10.0.0.5")], resolv)
    )
    result = _run(monkeypatch, reads=lambda script: "", resolver=lambda ip: ("db.corp.example", [], []))
    assert _rdns_ids(result) == ["h-rdns-10.0.0.5"]


# --- acceptance 4: a public neighbour is not resolved --------------------
def test_public_neighbour_is_skipped(monkeypatch):
    monkeypatch.setattr(
        app.reads_mod, "run", lambda *a, **k: _batch([_neighbour("8.8.8.8")], ResolvConf((), (), ()))
    )
    result = _run(monkeypatch, reads=lambda script: "", resolver=lambda ip: ("dns.google", [], []))
    assert _rdns_ids(result) == []


# --- acceptance 5: a failing resolver leaves the neighbour unnamed --------
def test_failing_resolver_does_not_break_the_run(monkeypatch):
    monkeypatch.setattr(
        app.reads_mod, "run", lambda *a, **k: _batch([_neighbour("10.0.0.5")], None)
    )

    def resolver(ip):
        raise OSError("nx")

    result = _run(monkeypatch, reads=lambda script: "", resolver=resolver)
    assert _rdns_ids(result) == []


# --- acceptance 6: the batch follows is_root -----------------------------
def test_batch_privileges_follow_is_root(monkeypatch):
    seen = {}

    def run(transport, privileged=True):
        seen["privileged"] = privileged
        return _batch()

    monkeypatch.setattr(app.reads_mod, "run", run)
    _run(monkeypatch, reads=lambda script: "", root=False)
    assert seen["privileged"] is False
