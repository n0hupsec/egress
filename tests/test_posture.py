"""Posture gaps in a fetched page (SPEC 8; OWASP A02, A05, A07, A08)."""
from types import SimpleNamespace

from egress.analyze.posture import (
    cookie_flags,
    mixed_content,
    scripts_without_sri,
    version_disclosure,
)


def _page(headers=None, body="", url="https://dmz.example/"):
    return SimpleNamespace(url=url, headers=headers or {}, body=body)


def test_a_cookie_without_flags_is_named_with_what_it_lacks():
    page = _page({"Set-Cookie": "sid=1; Path=/"})
    assert cookie_flags(page) == ["sid without secure, httponly, samesite"]


def test_a_hardened_cookie_is_not_a_finding():
    page = _page({"Set-Cookie": "sid=1; Secure; HttpOnly; SameSite=Lax"})
    assert cookie_flags(page) == []


def test_a_partial_flag_set_reports_only_the_gap():
    page = _page({"Set-Cookie": "sid=1; Secure"})
    assert cookie_flags(page) == ["sid without httponly, samesite"]


def test_a_banner_is_a_finding_and_a_bare_server_is_not():
    assert version_disclosure(_page({"Server": "nginx/1.18.0"})) == ["server: nginx/1.18.0"]
    assert version_disclosure(_page()) == []


def test_an_external_script_without_integrity_is_a_finding():
    body = '<script src="https://cdn.example/x.js"></script>'
    assert scripts_without_sri(_page(body=body)) == ["https://cdn.example/x.js"]


def test_integrity_clears_the_script_and_local_ones_do_not_count():
    body = (
        '<script src="https://cdn.example/x.js" integrity="sha384-abc"></script>'
        '<script src="/app.js"></script>'
    )
    assert scripts_without_sri(_page(body=body)) == []


def test_mixed_content_only_on_https():
    body = '<img src="http://cdn.example/x.png">'
    assert mixed_content(_page(body=body)) == ["http://cdn.example/x.png"]
    assert mixed_content(_page(body=body, url="http://dmz.example/")) == []

