"""Reserved TLDs need host context: re.test() and form.invalid are not hosts."""
from egress.analyze import extract


def test_js_method_call_is_not_a_host():
    assert extract.internal_hostnames("if (re.test(str)) return") == []


def test_angular_invalid_property_is_not_a_host():
    assert extract.internal_hostnames("this.form.invalid") == []


def test_a_reserved_tld_with_url_context_counts():
    assert ("internal_hostname", "build.test") in extract.internal_hostnames("see https://build.test/")


def test_a_reserved_tld_with_host_context_counts():
    assert ("internal_hostname", "build.test") in extract.internal_hostnames("host: build.test")


def test_a_reserved_tld_with_a_port_counts():
    assert ("internal_hostname", "build.test") in extract.internal_hostnames("build.test:8080")


def test_a_sibling_reserved_tld_still_counts():
    assert extract.internal_hostnames("staging.corp.example", ("corp.example",)) == [
        ("staging_hostname", "staging.corp.example")
    ]
