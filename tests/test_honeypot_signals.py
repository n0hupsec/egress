"""Ticket 20 - honeypot signals derived from collected data."""
from types import SimpleNamespace

from egress import app, pipeline
from egress.collect.transport import Response
from egress.infer import honeypot_signals
from egress.state import Machine

BASE = "https://dmz.example"
SAME = '<html><body><a href="/api/v1">x</a>portal</body></html>'


def _page(body, headers=None, url=None):
    return SimpleNamespace(body=body, headers=headers or {}, url=url or BASE + "/portal")


def _recon(*pages):
    return SimpleNamespace(pages=list(pages))


# --- acceptance 1 and 2: catch-all weight by count -----------------------
def test_three_identical_bodies_are_decisive_and_executed():
    signal = honeypot_signals.catch_all([_page(SAME)] * 3)
    assert signal.weight == "decisive"
    assert signal.executed is True
    assert signal.ruled_out is True


def test_two_identical_bodies_are_only_support():
    assert honeypot_signals.catch_all([_page(SAME)] * 2).weight == "supporting"


# --- acceptance 3: different bodies, no catch-all -----------------------
def test_different_bodies_give_no_catch_all():
    assert honeypot_signals.catch_all([_page("a", url=BASE + "/a"), _page("b", url=BASE + "/b"), _page("c", url=BASE + "/c")]) is None


def test_a_resource_does_not_make_a_catch_all_decisive():
    pages = [_page(SAME), _page(SAME), _page(SAME, url=BASE + "/main.js")]
    assert honeypot_signals.catch_all(pages).weight == "supporting"


# --- acceptance 4: PTR ---------------------------------------------------
def test_neighbours_without_ptr_are_a_signal():
    neighbours = [SimpleNamespace(name=None)]
    assert honeypot_signals.missing_ptr(neighbours).weight == "supporting"


def test_neighbours_with_ptr_are_not_a_signal():
    assert honeypot_signals.missing_ptr([SimpleNamespace(name="db.corp")]) is None


# --- acceptance 5: every signal explains itself and its alternative -----
def _no_dns(host, *a, **k):
    raise OSError("no such host")


def test_every_signal_carries_both_explanations():
    signals = honeypot_signals.derive(
        _recon(_page(SAME), _page(SAME), _page(SAME)), ["db01"], resolver=_no_dns
    )
    assert signals
    assert all(signal.explanation and signal.alternative for signal in signals)


# --- acceptance 6: nothing collected, no signals ------------------------
def test_empty_input_gives_no_signals():
    assert honeypot_signals.derive(_recon()) == ()


def test_missing_etag_is_a_signal_when_absent():
    assert honeypot_signals.missing_etag([_page(SAME)]) is not None


def test_etag_present_removes_the_signal():
    assert honeypot_signals.missing_etag([_page(SAME, {"ETag": "x"})]) is None


# --- the signals reach the honeypot ------------------------------------
def test_signals_are_added_before_computing_the_level(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")
    seen = {}
    real = app.compute_honeypot

    def fake(signals):
        signals = list(signals)
        seen["signals"] = [s for s in signals if isinstance(s, honeypot_signals.Signal)]
        return real(signals)

    monkeypatch.setattr(app, "compute_honeypot", fake)
    pages = {
        BASE + "/robots.txt": Response("", 200, {}, SAME),
        BASE + "/sitemap.xml": Response("", 200, {}, SAME),
    }
    machine = Machine()
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    app.run(BASE, machine=machine, transport=lambda url: pages.get(url, Response(url, 404, {}, "")), fmt="json", color=False)
    assert seen["signals"]


def test_derive_can_reach_high():
    recon = _recon(_page(SAME), _page(SAME), _page(SAME))
    signals = honeypot_signals.derive(recon, ["db01"], resolver=_no_dns)
    assert app.compute_honeypot(signals).level == "high"
