"""The proxy is a decision, never a default."""

import urllib.request

from egress.collect.transport import HttpTransport


def _has_proxy(opener):
    return any(isinstance(handler, urllib.request.ProxyHandler) for handler in opener.handlers)


def test_no_proxy_means_a_direct_fetch():
    direct = HttpTransport()
    assert not _has_proxy(direct._opener)
    assert not _has_proxy(direct._opener_static)


def test_a_proxy_is_installed_for_both_openers():
    proxied = HttpTransport(proxy="http://127.0.0.1:8080")
    assert _has_proxy(proxied._opener)
    assert _has_proxy(proxied._opener_static)
