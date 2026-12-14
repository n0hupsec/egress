"""Passive leaks in headers and markup already fetched (SPEC 8)."""
from types import SimpleNamespace

from egress.analyze.leaks import leaks, missing_security_headers

BASE = "https://dmz.example/app"


def _page(headers=None, body=""):
    return SimpleNamespace(url=BASE, headers=headers or {}, body=body)


def test_csp_names_the_hosts_it_trusts_and_skips_self():
    page = _page({"Content-Security-Policy": "connect-src self https://api.corp.example; img-src data:"})
    assert leaks(page) == [("csp_host", "api.corp.example")]


def test_cors_with_an_origin_names_it():
    page = _page({"Access-Control-Allow-Origin": "https://portal.corp.example"})
    assert ("cors_origin", "portal.corp.example") in leaks(page)


def test_a_wildcard_alone_is_not_a_leak_but_with_credentials_is():
    assert leaks(_page({"Access-Control-Allow-Origin": "*"})) == []
    page = _page({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
    assert leaks(page) == [("cors_origin", "*")]


def test_cookie_domain_names_the_scope():
    page = _page({"Set-Cookie": "sid=1; Domain=.corp.example; Path=/"})
    assert ("cookie_domain", "corp.example") in leaks(page)


def test_a_proxy_header_is_kept_with_its_name():
    page = _page({"X-Backend-Server": "app01.internal"})
    assert leaks(page) == [("proxy_header", "x-backend-server: app01.internal")]


def test_preconnect_names_the_host():
    page = _page(body='<link rel="preconnect" href="https://sso.corp.example">')
    assert leaks(page) == [("preconnect", "sso.corp.example")]


def test_a_form_pointing_elsewhere_is_a_leak_and_a_local_one_is_not():
    assert leaks(_page(body='<form action="https://login.corp.example/x">')) == [
        ("form_action", "login.corp.example")
    ]
    assert leaks(_page(body='<form action="/x">')) == []


def test_library_and_schema_hosts_are_ignored():
    page = _page({"Content-Security-Policy": "connect-src https://cdn.jsdelivr.net https://www.w3.org"})
    assert leaks(page) == []


def test_missing_security_headers_are_listed_and_present_ones_are_not():
    bare = missing_security_headers(_page())
    assert "strict-transport-security" in bare
    sent = missing_security_headers(_page({"Strict-Transport-Security": "max-age=60"}))
    assert "strict-transport-security" not in sent



def _same_host(url, status=200, headers=None, body=""):
    from egress.collect.transport import Response
    return Response(url, status, headers or {}, body)


def test_a_cross_host_redirect_is_kept_and_not_dropped(monkeypatch):
    from egress import pipeline
    from egress.collect.transport import Response
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        if url.endswith("/egress-404-baseline"):
            return Response(url, 404, {}, "nf")
        return Response("https://sso.corp.example/login", 302, {}, "")

    stages = pipeline.collect("https://dmz.example/", transport)
    redirects = [f.value for f in stages.findings if f.kind == "redirect_target"]
    assert "https://sso.corp.example/login" in redirects


def test_a_csp_header_becomes_a_finding(monkeypatch):
    from egress import pipeline
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")

    def transport(url):
        if url.endswith("/egress-404-baseline"):
            return _same_host(url, 404, {}, "nf")
        return _same_host(url, 200, {"Content-Security-Policy": "connect-src https://api.corp.example"}, "<html></html>")

    stages = pipeline.collect("https://dmz.example/", transport)
    assert ("csp_host", "api.corp.example") in [(f.kind, f.value) for f in stages.findings]



def test_the_second_cookie_domain_is_not_lost():
    page = _page({"Set-Cookie": "a=1; Domain=.one.example, b=2; Domain=.two.example"})
    found = [value for kind, value in leaks(page) if kind == "cookie_domain"]
    assert found == ["one.example", "two.example"]
