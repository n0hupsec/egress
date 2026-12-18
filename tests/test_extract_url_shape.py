"""Regression: trailing ampersands and static clientlibs are not endpoints."""
from egress.analyze import extract


def test_a_trailing_ampersand_is_stripped_from_an_absolute_url():
    text = "see https://www.renfe.com/es/es/inspirate/rutas& here"
    values = extract.js_endpoints(text, "https://www.renfe.com/es/es")
    assert "https://www.renfe.com/es/es/inspirate/rutas" in values
    assert all(not value.endswith("&") for value in values)


def test_the_same_url_with_and_without_ampersand_collapses():
    text = ("https://www.renfe.com/es/es/inspirate/rutas "
            "https://www.renfe.com/es/es/inspirate/rutas&")
    values = extract.js_endpoints(text, "https://www.renfe.com/es/es")
    assert values.count("https://www.renfe.com/es/es/inspirate/rutas") == 1


def test_an_aem_clientlib_is_not_an_api_base():
    text = "/v1/clientlibs/core.wcm.components.commons.datalayer.v1.lc-1797271707519-lc.min.js"
    assert extract.api_bases(text) == []


def test_a_js_or_css_file_is_not_an_api_base():
    assert extract.api_bases("https://a.example/v1/app.min.js") == []
    assert extract.api_bases("/cdn/v2/styles.css") == []


def test_a_real_api_base_and_a_json_spec_survive():
    assert "https://a.example/api/v1/users" in extract.api_bases("see https://a.example/api/v1/users")
    assert "/api/v2/search.json" in extract.api_bases('"/api/v2/search.json"')
