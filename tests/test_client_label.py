"""The header label says what the run left on the wire."""
from types import SimpleNamespace

from egress.app import _client_label


def test_label_carries_the_profile_and_the_tls_policy():
    client = SimpleNamespace(client="curl_cffi chrome", tls_policy="verified")
    assert _client_label(client) == "curl_cffi chrome | tls verified"


def test_label_says_when_the_interface_was_dropped():
    client = SimpleNamespace(
        client="curl_cffi chrome", tls_policy="verified", iface_ignored=True
    )
    assert _client_label(client) == "curl_cffi chrome | tls verified | iface ignored"


def test_label_says_when_the_certificate_reader_is_missing():
    client = SimpleNamespace(
        client="curl_cffi chrome",
        tls_policy="verified",
        tls_note="sans unavailable",
    )
    assert _client_label(client) == "curl_cffi chrome | tls verified | sans unavailable"


def test_no_client_means_no_label():
    assert _client_label(SimpleNamespace()) == ""
