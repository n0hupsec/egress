"""Option B: HTML anchors are navigation, not js_endpoint candidates."""
from egress.analyze import extract


def test_an_absolute_anchor_href_is_not_a_js_endpoint():
    html = '<a href="https://www.renfe.com/es/es/viajar/el-viaje">viajar</a>'
    values = extract.js_endpoints(html, "https://www.renfe.com/es/es")
    assert "https://www.renfe.com/es/es/viajar/el-viaje" not in values


def test_a_relative_anchor_href_is_not_a_js_endpoint():
    html = '<a href="/es/es/viajar/el-viaje">viajar</a>'
    values = extract.js_endpoints(html, "https://www.renfe.com/es/es")
    assert "https://www.renfe.com/es/es/viajar/el-viaje" not in values


def test_a_js_literal_in_a_script_tag_is_still_a_js_endpoint():
    html = '<script>fetch("/api/v1/users")</script>'
    values = extract.js_endpoints(html, "https://a.example/")
    assert "https://a.example/api/v1/users" in values


def test_an_anchor_inside_a_script_string_is_also_masked():
    html = """<script>const l = '<a href="/es/es/viajar">v</a>';</script>"""
    values = extract.js_endpoints(html, "https://www.renfe.com/es/es")
    assert "https://www.renfe.com/es/es/viajar" not in values


def test_a_script_src_is_still_extracted():
    assert "/main.af3f.js" in extract.js_endpoints('<script src="main.af3f.js"></script>')
