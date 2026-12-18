"""JSON host keys count as host context for bare names."""
from egress.analyze import extract


def test_a_quoted_host_key_is_context():
    assert ("internal_hostname", "db01") in extract.internal_hostnames('{"host": "db01"}')


def test_a_quoted_hostname_key_is_context():
    assert ("internal_hostname", "jump") in extract.internal_hostnames('{"hostname": "jump"}')


def test_a_quoted_server_key_is_context():
    assert ("internal_hostname", "db02") in extract.internal_hostnames('{"server": "db02"}')


def test_upstream_and_backend_keys_are_context():
    assert ("internal_hostname", "db03") in extract.internal_hostnames('{"upstream": "db03"}')
    assert ("internal_hostname", "db04") in extract.internal_hostnames('{"backend": "db04"}')


def test_a_name_key_alone_is_not_context():
    assert extract.internal_hostnames('{"name": "db01"}') == []


def test_a_plain_word_after_a_host_key_is_still_dropped():
    assert extract.internal_hostnames('{"host": "running"}') == []
