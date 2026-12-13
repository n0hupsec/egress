"""Posture gaps in a fetched page (SPEC 8; OWASP A02, A05, A07, A08)."""
from types import SimpleNamespace

from egress.analyze.posture import (
    auth_challenge,
    cookie_flags,
    default_page,
    verbose_error,
    https_probe_url,
    mixed_content,
    redirected_to_https,
    ssrf_probe_url,
    fetched_the_marker,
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



def test_an_http_page_probes_itself_and_an_https_one_does_not():
    assert https_probe_url(_page(url="http://dmz.example/x")) == "http://dmz.example/x"
    assert https_probe_url(_page(url="https://dmz.example/x")) == ""


def test_the_ssrf_probe_carries_the_marker_and_keeps_the_query():
    assert ssrf_probe_url(_page(url="http://dmz.example/x")) == (
        "http://dmz.example/x?next=https://egress.invalid/x"
    )
    assert ssrf_probe_url(_page(url="http://dmz.example/x?a=1")).endswith("&next=https://egress.invalid/x")


def test_a_redirect_to_https_counts_and_a_200_does_not():
    from egress.collect.transport import Response
    jump = Response("http://dmz.example/", 301, {"Location": "https://dmz.example/"})
    stay = Response("http://dmz.example/", 200, {})
    assert redirected_to_https(jump) is True
    assert redirected_to_https(stay) is False


def test_the_marker_has_to_come_back_in_the_body():
    from egress.collect.transport import Response
    assert fetched_the_marker(Response("http://dmz.example/", 200, {}, "see https://egress.invalid/x")) is True
    assert fetched_the_marker(Response("http://dmz.example/", 200, {}, "nothing")) is False


def _budget():
    from types import SimpleNamespace
    return SimpleNamespace(admit=lambda *a: (True, None))


def test_the_runner_confirms_when_the_redirect_is_missing_and_degrades_when_it_is_there():
    from types import SimpleNamespace
    from egress import app
    from egress.collect.transport import Response
    machine = SimpleNamespace(clock=lambda: 0.0)
    hypothesis = {"id": "h-1", "kind": "https_redirect_absent", "url": "http://dmz.example/"}
    degraded = []
    hits = app._posture([hypothesis], machine, _budget(), lambda url: Response(url, 200, {}), [], None, degraded)
    assert hits == 1
    degraded = []
    jump = lambda url: Response(url, 301, {"Location": "https://dmz.example/"})
    assert app._posture([hypothesis], machine, _budget(), jump, [], None, degraded) == 0
    assert degraded



def test_a_shipped_page_is_named_by_its_marker():
    assert default_page(_page(body="<h1>Welcome to nginx!</h1>")) == ["welcome to nginx"]
    assert default_page(_page(body="<h1>My app</h1>")) == []


def test_a_stack_trace_is_named_by_its_marker():
    assert verbose_error(_page(body="Traceback (most recent call last):")) == [
        "traceback (most recent call last)"
    ]
    assert verbose_error(_page(body="ok")) == []


def test_the_auth_scheme_is_read_and_nothing_else():
    assert auth_challenge(_page({"WWW-Authenticate": "Basic realm=x"})) == ["Basic"]
    assert auth_challenge(_page()) == []

