"""A bare English word is not a host; a machine name is."""
from egress.analyze.extract import internal_hostnames


def test_a_status_word_is_not_a_host():
    assert internal_hostnames("server: running") == []
    assert internal_hostnames("host: new") == []


def test_a_machine_name_with_a_digit_is_a_host():
    assert ("internal_hostname", "db01") in internal_hostnames("server: db01")


def test_a_service_word_is_a_host():
    assert ("internal_hostname", "jump") in internal_hostnames("host: jump")


def test_the_internal_suffix_is_recognised():
    assert ("internal_hostname", "api.interno.internal") in internal_hostnames(
        "see api.interno.internal"
    )


def test_a_public_domain_is_not_internal():
    assert internal_hostnames("see dog.ceo") == []
