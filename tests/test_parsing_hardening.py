"""Parsing hardening: honest defaults, shell quoting, parser bounds, extractor filters."""
import time

import pytest

from egress.analyze import extract
from egress import pipeline
from egress.app import _observation
from egress.collect.reads.parsers import (
    parse_mounts,
    parse_neigh,
    parse_resolv,
    parse_routes,
    parse_sockets,
)
from egress.collect.recon import visitor
from egress.collect.transport import Response
from egress.model.veracity import compute_veracity
from egress.pipeline import raw_hypotheses


# --- X1: defaults must not forge confirmation -------------------------------
def test_observation_defaults_are_cautious():
    obs = _observation({}, 0, "t")
    assert obs.ruled_out is False
    assert obs.executed is False
    assert obs.source_strength == "weak"
    assert obs.basis == "inference"


def test_empty_observation_is_unknown_not_confirmed():
    assert compute_veracity([_observation({}, 0, "t")]).grade == "unknown"


# --- X2: comment text is interpolated into a shell command -----------------
def test_a_comment_with_a_path_becomes_a_command():
    findings = [
        finding
        for finding in extract.analyze("<!-- TODO: rebuild /cache/x -->")
        if finding.kind == "html_comment"
    ]
    assert findings
    command = raw_hypotheses(findings, "10.0.0.1", platform="posix")[0]["command"]
    assert "/cache/x" in command




def test_endpoint_command_targets_the_endpoint():
    finding = extract.Finding("js_endpoint", "/api/v1/users", "https://dmz.example/app.js")
    command = raw_hypotheses([finding], "10.0.0.1", platform="posix")[0]["command"]
    assert "https://dmz.example/api/v1/users" in command


def test_absolute_value_is_not_rewritten():
    finding = extract.Finding("api_base", "https://api.dmz.example/v1", "https://dmz.example/")
    command = raw_hypotheses([finding], "10.0.0.1", platform="posix")[0]["command"]
    assert "https://api.dmz.example/v1" in command

# --- X3-X6: parsers ---------------------------------------------------------
def test_routes_without_header_keep_the_first_route():
    text = (
        "eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "eth1\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    )
    routes = parse_routes(text)
    assert len(routes) == 2
    assert routes[0].iface == "eth0"
    assert routes[1].mask == "255.255.255.0"


def test_out_of_range_octets_are_rejected():
    with pytest.raises(ValueError):
        parse_neigh("999.300.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n")


def test_uppercase_zero_mac_is_skipped():
    text = (
        "10.0.0.1 0x1 0x2 AA:BB:CC:DD:EE:FF * eth0\n"
        "10.0.0.2 0x1 0x2 00:00:00:00:00:00 * eth0\n"
    )
    assert [neighbour.ip for neighbour in parse_neigh(text)] == ["10.0.0.1"]


def test_bind_style_port_is_stripped():
    conf = parse_resolv("nameserver 10.0.0.1#53\nsearch corp.local\n")
    assert conf.nameservers == ("10.0.0.1",)


# --- X7-X10: extraction -----------------------------------------------------
def test_long_values_are_capped():
    findings = extract.analyze("/" + "a" * 4000 + ".js")
    assert findings
    assert all(len(finding.value) <= extract.MAX_VALUE for finding in findings)


def test_many_unterminated_openers_stay_fast():
    text = "<!--" * 2000
    start = time.monotonic()
    extract.html_comments(text)
    assert time.monotonic() - start < 0.5


def test_token_containing_example_survives():
    assert "Kd9fQ2mLp7Xzexample" in extract.secret_candidates(
        'api_key = "Kd9fQ2mLp7Xzexample"'
    )


def test_extension_suffix_is_not_internal():
    assert extract.internal_hostnames("app.config.json") == []


def test_ms_inside_items_is_not_a_token():
    assert extract.txt_tokens("items=ABCDEFGHIJK") == []


def test_include_outside_spf_is_not_a_record():
    assert extract.spf_includes("include:jquery.min.js") == []


def test_token_word_inside_the_value_is_not_context():
    assert extract.secret_candidates("aB3kE9qR2tY7tokenX") == []


def test_stripe_prefixed_key_survives_the_underscore():
    assert "sk_test_0000000000000000" in extract.secret_candidates(
        'api_key = "sk_test_0000000000000000"'
    )


def test_spaced_h_is_not_a_context_cue():
    assert extract.internal_hostnames('h = "prod"') == []


def test_octets_above_255_are_not_private():
    assert extract.internal_hostnames("10.999.1.1") == []


def test_trailing_punctuation_leaves_the_endpoint():
    assert extract.js_endpoints("see https://api.example.com/v1.") == [
        "https://api.example.com/v1"
    ]


def test_sibling_match_ignores_case():
    assert ("internal_hostname", "db.corp.example") in extract.internal_hostnames(
        "db.Corp.Example", ("Corp.Example",)
    )


def test_real_file_names_are_still_dropped():
    assert extract.internal_hostnames("jquery.min.js") == []


# --- X11: an out-of-scope fetch does not burn the visitor budget ------------
class _Redirect:
    def __init__(self):
        self.calls = 0

    def __call__(self, url):
        self.calls += 1
        if self.calls == 1:
            return Response("https://other.example/x", 302, {}, "")
        return Response(url, 200, {}, "ok")


def test_out_of_scope_fetch_does_not_burn_the_budget():
    result = visitor(_Redirect(), "https://dmz.example/")
    assert result.out_of_scope == ["https://other.example/x"]
    assert result.pages
# --- the target page is the corpus, not only the static paths --------------
def test_base_url_is_fetched_first():
    calls = []

    def transport(url):
        calls.append(url)
        return Response(url, 200, {}, "ok")

    visitor(transport, "https://dmz.example/")
    assert calls[0] == "https://dmz.example/"


def test_namespace_urls_are_not_endpoints():
    text = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>'
    assert extract.js_endpoints(text) == []


def test_same_finding_on_two_pages_is_one_row():
    first = extract.Finding("disallowed_path", "/admin", "https://a/")
    second = extract.Finding("disallowed_path", "/admin", "https://b/")
    assert pipeline._dedupe([first, second]) == [first]

def test_ipv6_socket_address_is_compressed():
    text = (
        "##tcp6\n"
        " 0: 00000000000000000000000001000000:0050 "
        "00000000000000000000000000000000:0000 0A\n"
    )
    assert parse_sockets(text)[0].local == "::1"


def test_odd_address_length_raises():
    with pytest.raises(ValueError):
        parse_routes("eth0 dead 00000000 0003 0 0 0 00000000 0 0 0\n")


def test_domain_directive_is_a_search_list():
    conf = parse_resolv("domain corp.example\nnameserver 10.0.0.1\n")
    assert "corp.example" in conf.search


def test_mount_escapes_are_decoded():
    mounts = parse_mounts("/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\n")
    assert mounts[0].path == "/mnt/my disk"

def test_absolute_and_relative_same_path_are_one_row():
    text = '<a href="/admin">x</a><loc>https://dmz.example/admin</loc>'
    values = [f.value for f in extract.analyze(text) if f.kind == "js_endpoint"]
    assert len(values) == 1


def test_a_comment_without_a_path_is_not_a_row():
    findings = extract.analyze("<!-- TODO: rebuild cache -->")
    assert [f for f in findings if f.kind == "html_comment"] == []
