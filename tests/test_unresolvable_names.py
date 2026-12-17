"""F6.1: internal names that do not resolve from outside are a honeypot signal."""
from types import SimpleNamespace

from egress import app
from egress.infer import honeypot_signals

BASE = "https://dmz.example"
SAME = '<html><body><a href="/api/v1">x</a>portal</body></html>'


def _page(body, url=None):
    return SimpleNamespace(body=body, headers={}, url=url or BASE + "/portal")


def _recon(*pages):
    return SimpleNamespace(pages=list(pages))


def _no_dns(host, *a, **k):
    raise OSError("no such host")


def _resolves(host, *a, **k):
    return [(2, 1, 6, "", ("203.0.113.9", 0))]


def test_internal_names_that_do_not_resolve_are_a_signal():
    signal = honeypot_signals.unresolvable_from_outside(
        ["db01", "api.interno.internal"], resolver=_no_dns
    )
    assert signal is not None
    assert signal.weight == "supporting"
    assert "do not resolve" in signal.explanation


def test_a_name_that_resolves_is_not_a_signal():
    assert honeypot_signals.unresolvable_from_outside(
        ["api.interno.internal"], resolver=_resolves
    ) is None


def test_no_names_is_no_signal():
    assert honeypot_signals.unresolvable_from_outside([], resolver=_no_dns) is None


def test_derive_with_catch_all_and_unresolvable_reaches_high():
    recon = _recon(_page(SAME), _page(SAME), _page(SAME))
    signals = honeypot_signals.derive(recon, ["db01"], resolver=_no_dns)
    assert app.compute_honeypot(signals).level == "high"


def test_derive_without_names_has_no_unresolvable_signal():
    recon = _recon(_page(SAME), _page(SAME), _page(SAME))
    signals = honeypot_signals.derive(recon, [], resolver=_no_dns)
    assert not any("do not resolve" in s.explanation for s in signals)
