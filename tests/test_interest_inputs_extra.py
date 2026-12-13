"""Interest inputs that actually differ per row (SPEC 19, 57)."""
from egress.analyze.extract import analyze
from egress.model.interest import (
    DEPTH_CAP,
    EXTERNAL_PENALTY,
    OCCURRENCE_CAP,
    compute_interest,
)

HTML = (
    '<img src="/assets/icons/a.svg"><img src="/assets/icons/b.svg">'
    '<img src="/assets/icons/c.svg"><script src="/main.js"></script>'
)


def test_assets_are_grouped_by_directory_with_a_count():
    assets = [f for f in analyze(HTML) if f.kind == "static_asset"]
    assert len(assets) == 1
    assert assets[0].count == 3
    assert assets[0].value.endswith(".svg")


def test_a_script_stays_a_js_endpoint():
    findings = analyze(HTML)
    assert any(f.kind == "js_endpoint" for f in findings)
    assert not any(f.kind == "static_asset" and f.value.endswith(".js") for f in findings)


def test_occurrences_count_repetition():
    findings = [f for f in analyze('<a href="/search/modelo"></a>' * 4) if f.kind == "js_endpoint"]
    assert findings and findings[0].count == 4


def test_depth_separates_two_rows_of_the_same_kind():
    flat = {"base": 20, "role": "web", "has_direct_observation": True, "path_depth": 0}
    deep = {"base": 20, "role": "web", "has_direct_observation": True, "path_depth": 2}
    assert compute_interest(deep) > compute_interest(flat)


def test_depth_and_repetition_are_capped():
    once = {"base": 20, "role": "web", "has_direct_observation": True, "path_depth": 20, "occurrences": 50}
    base = {"base": 20, "role": "web", "has_direct_observation": True}
    assert compute_interest(once) - compute_interest(base) == DEPTH_CAP + OCCURRENCE_CAP


def test_external_origin_is_penalised():
    inside = {"base": 25, "role": "web", "has_direct_observation": True}
    outside = {"base": 25, "role": "web", "has_direct_observation": True, "external": True}
    assert compute_interest(outside) == compute_interest(inside) - EXTERNAL_PENALTY



def test_the_snapshot_marks_another_host_as_external():
    from egress.app import _interest_inputs as snapshot
    assert snapshot({"url": "https://dog.ceo/x"}, None, "http://localhost:4200/")["external"] is True
    assert snapshot({"url": "http://localhost:8080/x"}, None, "http://localhost:4200/")["external"] is False


def test_the_snapshot_counts_path_depth():
    from egress.app import _interest_inputs as snapshot
    assert snapshot({"url": "http://localhost:8080/api/articulos"}, None)["path_depth"] == 2


def test_a_static_asset_carries_base_8():
    from egress.pipeline import _interest_inputs as from_finding
    assert from_finding("static_asset", "/assets/a.svg")["base"] == 8

