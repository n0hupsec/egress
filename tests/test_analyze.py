"""Ticket 09 - offline ANALYZE, one test per kind and per hardening rule."""
import pathlib

import pytest

from egress.analyze import analyze, extract

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
SIBLINGS = ("corp.example",)
KINDS = (
    "api_base",
    "disallowed_path",
    "html_comment",
    "internal_hostname",
    "js_endpoint",
    "secret_candidate",
    "sourcemap",
    "spf_include",
    "staging_hostname",
    "txt_token",
)


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def _corpus():
    return "\n".join(
        _fixture(name)
        for name in ("analyze_page.html", "analyze_app.js", "analyze_headers.txt")
    )


# --- acceptance 1: every kind has an extractor and a fixture -----------------
@pytest.mark.parametrize("kind", KINDS)
def test_each_kind_is_extracted(kind):
    findings = analyze(_corpus(), siblings=SIBLINGS)
    assert any(finding.kind == kind for finding in findings)


def test_every_finding_carries_its_source():
    findings = analyze("/api/v1/users", source="https://dmz.example/app.js")
    assert findings[0].source == "https://dmz.example/app.js"


# --- acceptance 2 and 3: secrets need a prefix or entropy, plus context ------
def test_prefixed_secret_with_context_passes():
    values = extract.secret_candidates('api_key = "AKIAABCDEFGHIJKLMNOP"')
    assert "AKIAABCDEFGHIJKLMNOP" in values


def test_prefixed_secret_without_context_fails():
    assert extract.secret_candidates("AKIAABCDEFGHIJKLMNOP") == []


def test_placeholder_is_discarded():
    assert extract.secret_candidates('secret = "changeme1234567890"') == []


def test_high_entropy_token_with_context_passes():
    values = extract.secret_candidates('token: "9f8a7b6c5d4e3f2a1b0c"')
    assert "9f8a7b6c5d4e3f2a1b0c" in values


def test_low_entropy_token_with_context_fails():
    assert extract.secret_candidates('key: "aaaaaaaaaaaaaaaaaaaa"') == []


# --- acceptance 4: library paths -------------------------------------------
def test_library_paths_are_discarded():
    values = extract.js_endpoints(
        "/node_modules/x/y.js /api/v1/users https://cdn.jsdelivr.net/a.js"
    )
    assert "/api/v1/users" in values
    assert not any("node_modules" in value for value in values)
    assert not any("jsdelivr" in value for value in values)


def test_closing_tags_are_not_paths():
    values = extract.js_endpoints("</body></html>")
    assert values == []


# --- acceptance 5: source maps ---------------------------------------------
def test_sourcemap_is_extracted():
    findings = analyze("//# sourceMappingURL=app.js.map")
    assert [finding.value for finding in findings if finding.kind == "sourcemap"] == [
        "app.js.map"
    ]


# --- acceptance 6: comments with a marker and a path -----------------------
def test_comment_with_marker_and_path_yields_the_path():
    findings = analyze("<!-- TODO mover /admin/export -->")
    assert [finding.value for finding in findings if finding.kind == "html_comment"] == [
        "/admin/export"
    ]


def test_comment_without_marker_is_ignored():
    findings = analyze("<!-- plain text -->")
    assert [finding for finding in findings if finding.kind == "html_comment"] == []


# --- acceptance 7: hostnames ------------------------------------------------
def test_private_and_local_hosts_are_internal():
    values = [value for _, value in extract.internal_hostnames("10.1.2.3 nas.local")]
    assert "10.1.2.3" in values
    assert "nas.local" in values


def test_public_domain_is_not_internal():
    values = [value for _, value in extract.internal_hostnames("www.example.com")]
    assert "www.example.com" not in values


def test_bare_host_needs_a_host_context():
    assert [value for _, value in extract.internal_hostnames('host: "db01"')] == ["db01"]
    assert extract.internal_hostnames("var prod = 1") == []


def test_sibling_domain_is_internal_and_staging_is_marked():
    values = extract.internal_hostnames("staging.corp.example", SIBLINGS)
    assert values == [("staging_hostname", "staging.corp.example")]


# --- acceptance 8: dedupe and stable order ---------------------------------
def test_duplicates_collapse():
    findings = analyze("/api/v1/users /api/v1/users")
    assert [finding.value for finding in findings if finding.kind == "js_endpoint"] == [
        "/api/v1/users"
    ]


def test_output_is_sorted_by_kind_then_value():
    findings = analyze("/b /a host: \"x1\"")
    assert list(findings) == sorted(findings, key=lambda f: (f.kind, f.value))


def test_a_long_plain_word_is_not_a_hostname():
    assert ("internal_hostname", "operationssorter") not in extract.internal_hostnames("host: operationssorter")


def test_a_short_bare_host_with_context_is_kept():
    assert ("internal_hostname", "jump") in extract.internal_hostnames("host: jump")


def test_an_anchor_route_or_page_is_not_a_js_endpoint():
    found = extract.js_endpoints('<a href="/public">x</a><a href="/about.html">y</a>')
    assert "/public" not in found
    assert "/about.html" not in found
def test_a_script_src_is_an_endpoint_and_an_anchor_is_not():
    found = extract.js_endpoints('<script src="/app.js"></script><a href="/api/v1/users">x</a>')
    assert "/app.js" in found
    assert "/api/v1/users" not in found
def test_a_concatenated_sitemap_is_split_into_urls():
    text = "https://a.example/x.htmlhttps://a.example/y.htmlhttps://a.example/z"
    found = extract.js_endpoints(text)
    assert len([url for url in found if url.startswith("https://")]) == 3


def test_a_private_ipv6_literal_is_an_internal_hostname():
    assert ("internal_hostname", "fd00::1") in extract.internal_hostnames("host: [fd00::1]:8080")


def test_a_public_ipv6_literal_is_not_an_internal_hostname():
    found = extract.internal_hostnames("host: [2606:4700::1]")
    assert not [value for _, value in found if value.startswith("2606")]


def test_a_long_plain_host_name_is_kept():
    assert ("internal_hostname", "internalserver") in extract.internal_hostnames("host: internalserver")


def test_a_dom_word_after_a_host_cue_is_dropped():
    found = extract.internal_hostnames("host: layout")
    assert ("internal_hostname", "layout") not in found


def test_a_word_used_as_a_dotted_prefix_is_dropped():
    found = extract.internal_hostnames("host: jump / jump.corp.local")
    assert ("internal_hostname", "jump") not in found


def test_a_short_name_with_a_digit_survives():
    assert ("internal_hostname", "db01") in extract.internal_hostnames("host: db01")


def test_a_doctype_declaration_is_not_a_host():
    text = '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN">'
    found = extract.internal_hostnames(text)
    assert ("internal_hostname", "w3c") not in found
    assert ("internal_hostname", "dtd") not in found


def test_a_protocol_relative_host_with_a_digit_or_a_host_word_still_counts():
    assert ("internal_hostname", "db01") in extract.internal_hostnames("//db01/api")
    assert ("internal_hostname", "jump") in extract.internal_hostnames("//jump/")


def test_a_bare_word_after_slashes_is_not_a_host():
    assert ("internal_hostname", "jira") not in extract.internal_hostnames("//jira/")

def test_a_relative_script_src_is_an_endpoint():
    assert extract.js_endpoints('<script src="main.af3f.js"></script>') == ["/main.af3f.js"]


def test_a_stylesheet_and_a_polyfill_are_not_endpoints():
    html = '<link href="styles.3.css"><script src="polyfills.f.js"></script>'
    assert extract.js_endpoints(html) == []


def test_the_same_endpoint_absolute_and_relative_is_not_duplicated():
    html = '<script src="/main.js"></script><script src="main.js"></script>'
    assert extract.js_endpoints(html) == ["/main.js"]

def test_robots_txt_is_a_page_not_an_endpoint():
    assert extract.js_endpoints('<a href="/robots.txt">') == []
    assert extract.js_endpoints('<a href="robots.txt">') == []


def test_an_anchor_pointing_at_a_json_spec_is_not_a_js_endpoint():
    assert extract.js_endpoints('<a href="/spec.json">x</a>') == []


def test_a_json_spec_literal_in_js_is_still_an_endpoint():
    assert "/spec.json" in extract.js_endpoints('fetch("/spec.json")')

def test_a_js_fragment_is_cut_at_its_delimiters():
    values = extract.js_endpoints("a(/api/x)`)}return c(/%NS%/g) d(/api/v1/users)")
    assert "/api/x" in values
    assert "/api/v1/users" in values
    assert all(")" not in value for value in values)


def test_a_url_is_cut_at_its_fragment():
    values = extract.js_endpoints("see https://angular.dev/a#b)`)}return")
    assert values == ["https://angular.dev/a"]

def test_a_minified_identifier_is_not_a_secret():
    assert extract.secret_candidates("api findTestabilityInTree getOwnPropertySymbols") == []
    assert extract.secret_candidates("token sk_live_4eC39HqLyjWDarjtT1zdp7dc") == [
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
    ]


def test_a_regex_literal_is_not_a_path():
    assert extract.js_endpoints("x = /_/g; y = /a/.test(s); z = /api/v1/users") == ["/api/v1/users"]

def test_a_url_without_a_host_dot_is_dropped():
    assert extract.js_endpoints("see http://fake and http://localhost:3000/x") == ["http://localhost:3000/x"]


def test_a_doc_link_on_another_host_is_dropped():
    text = "see https://angular.dev/x and http://localhost:3000/users/check"
    assert extract.js_endpoints(text, "http://localhost:4200/") == ["http://localhost:3000/users/check"]

def test_a_parent_path_and_its_child_both_survive():
    findings = extract.analyze(
        "http://localhost:3000/users http://localhost:3000/users/check"
    )
    values = [f.value for f in findings if f.kind == "js_endpoint"]
    assert values == [
        "http://localhost:3000/users",
        "http://localhost:3000/users/check",
    ]

def test_an_external_api_is_kept_and_a_doc_link_is_not():
    text = "a('https://dog.ceo/api/breeds/image/random') b('https://angular.dev/best-practices/security')"
    found = extract.js_endpoints(text, "http://localhost:4200/")
    assert found == ["https://dog.ceo/api/breeds/image/random"]


def test_a_regex_literal_with_flags_is_not_a_path():
    text = "x.replace(/_/g, 'y'); if(/.test(a)) z(/%NS%/g)"
    assert extract.js_endpoints(text) == []


def test_a_regex_port_is_not_a_path():
    assert extract.js_endpoints("e.url.match(/8080\\//)") == []


def test_a_composed_fragment_is_joined_to_its_variable_parent():
    text = 'this.e="http://localhost:8080/api/proveedores";this.http.get(this.e+"/page/"+n)'
    found = extract.js_endpoints(text, "http://localhost:4200/main.js")
    assert "http://localhost:8080/api/proveedores/page" in found


def test_a_route_becomes_absolute_on_the_target():
    found = extract.js_endpoints('routerLink:"/home"', "http://localhost:4200/a.js")
    assert found == ["http://localhost:4200/home"]


def test_a_sixteen_character_identifier_is_not_a_secret():
    assert extract.secret_candidates("u0275routerPageId lastCookieString") == []


def test_an_admin_panel_becomes_an_absolute_endpoint():
    assert extract.admin_panels('href="/phpmyadmin/"', "http://a.example/p") == [
        "http://a.example/phpmyadmin"
    ]


def test_a_form_with_a_named_input_is_an_injection_candidate():
    found = extract.injectable_params(
        '<form action="/login"><input name="user"></form>', "http://a.example/p"
    )
    assert found == ["http://a.example/login?user="]


def test_a_url_with_a_query_is_an_injection_candidate():
    found = extract.injectable_params('fetch("/api/items?id=1")', "http://a.example/p")
    assert found == ["http://a.example/api/items?id=1"]


def test_a_form_without_inputs_is_not_a_candidate():
    assert extract.injectable_params('<form action="/x"></form>', "http://a.example/p") == []

def test_a_relative_sitemap_loc_becomes_an_endpoint():
    found = extract.analyze(
        "<urlset><url><loc>/api/v2/users</loc></url></urlset>", source="https://a.example/"
    )
    assert "https://a.example/api/v2/users" in [f.value for f in found if f.kind == "js_endpoint"]


def test_a_sitemap_page_is_not_an_endpoint():
    found = extract.analyze("<urlset><loc>/about.html</loc></urlset>", source="https://a.example/")
    assert "/about.html" not in [f.value for f in found if f.kind == "js_endpoint"]


def test_a_cross_host_sitemap_loc_survives_without_api():
    found = extract.analyze(
        "<urlset><loc>https://docs.example/manual</loc></urlset>", source="https://a.example/"
    )
    assert "https://docs.example/manual" in [f.value for f in found if f.kind == "js_endpoint"]


def test_the_sitemap_namespace_is_not_an_endpoint():
    found = extract.analyze(
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>', source="https://a.example/"
    )
    assert not [f for f in found if "sitemaps.org" in f.value]


def test_a_security_txt_policy_is_an_endpoint():
    found = extract.analyze(
        "Policy: https://a.example/security\nContact: mailto:s@a.example\n",
        source="https://a.example/",
    )
    values = [f.value for f in found if f.kind == "js_endpoint"]
    assert "https://a.example/security" in values
    assert not [value for value in values if value.startswith("mailto:")]

def test_a_sitemap_over_the_cap_is_truncated():
    body = "<urlset>" + "".join(f"<loc>/api/v1/x{i}</loc>" for i in range(250)) + "</urlset>"
    assert len(extract.sitemap_locs(body, "https://a.example/")) == extract.SITEMAP_MAX


def test_a_body_without_the_sitemap_shape_is_ignored():
    assert extract.sitemap_locs("<loc>/api/v1</loc>", "https://a.example/") == []


def test_a_page_that_only_mentions_policy_is_not_a_security_txt():
    page = ("https://a.example/doc", "See Policy: https://a.example/p\n")
    found = extract.analyze(
        "See Policy: https://a.example/p\n", source="https://a.example/", pages=[page]
    )
    assert "https://a.example/p" not in [f.value for f in found if f.kind == "js_endpoint"]


def test_the_security_txt_page_is_read_through_its_path():
    page = ("https://a.example/security.txt", "Policy: https://a.example/p\n")
    found = extract.analyze(
        "Policy: https://a.example/p\n", source="https://a.example/", pages=[page]
    )
    assert "https://a.example/p" in [f.value for f in found if f.kind == "js_endpoint"]

def test_an_over_cap_sitemap_names_what_it_dropped():
    body = "<urlset>" + "".join(f"<loc>/api/v1/x{i}</loc>" for i in range(250)) + "</urlset>"
    notes = []
    extract.sitemap_locs(body, "https://a.example/", notes)
    assert notes and "250" in notes[0] and "200" in notes[0]


def test_analyze_passes_the_note_of_a_truncated_sitemap():
    body = "<urlset>" + "".join(f"<loc>/api/v1/x{i}</loc>" for i in range(250)) + "</urlset>"
    notes = []
    page = ("https://a.example/sitemap.xml", body)
    extract.analyze(body, "https://a.example/", pages=[page], notes=notes)
    assert notes


def test_a_declared_row_carries_the_static_that_declared_it():
    body = "Contact: mailto:s@a.example\nPolicy: https://a.example/security\n"
    page = ("https://a.example/security.txt", body)
    found = extract.analyze(body, "https://a.example/", pages=[page])
    row = next(f for f in found if f.kind == "js_endpoint")
    assert row.source == "https://a.example/security.txt"
    assert row.declared == "https://a.example/security.txt"
