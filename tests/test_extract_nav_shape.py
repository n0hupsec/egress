"""Same-host deep paths are navigation pages, not endpoints."""
from egress.analyze import extract

BASE = "https://portal.example/es/es"


def test_a_deep_same_host_path_is_not_an_endpoint():
    text = "see https://portal.example/es/es/travel/trip here"
    values = extract.js_endpoints(text, BASE)
    assert "https://portal.example/es/es/travel/trip" not in values


def test_the_target_self_link_is_not_an_endpoint():
    assert extract.js_endpoints("see https://portal.example/es/es here", BASE) == []


def test_a_deep_api_path_survives():
    values = extract.js_endpoints("see https://portal.example/api/v2/users here", BASE)
    assert "https://portal.example/api/v2/users" in values


def test_a_single_segment_route_survives():
    values = extract.js_endpoints('routerLink:"/home"', BASE)
    assert "https://portal.example/home" in values


def test_a_file_with_an_extension_survives():
    values = extract.js_endpoints("see https://portal.example/static/app.js here", BASE)
    assert "https://portal.example/static/app.js" in values


def test_a_deep_html_page_is_not_an_endpoint():
    values = extract.js_endpoints("see https://portal.example/es/es/travel/about.html here", BASE)
    assert values == []
