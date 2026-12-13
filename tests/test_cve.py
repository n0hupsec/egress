"""Offline version to CVE match (SPEC 8; OWASP A06)."""
from egress.analyze.cve import match


def test_a_vulnerable_banner_names_the_cve_and_the_version():
    assert match("server: nginx/1.18.0") == [
        "CVE-2021-23017 (nginx 1.18.0)",
        "CVE-2022-41741 (nginx 1.18.0)",
    ]

def test_the_first_fix_drops_only_its_own_cve():
    assert match("server: nginx/1.20.1") == ["CVE-2022-41741 (nginx 1.20.1)"]


def test_a_newer_version_is_clean():
    assert match("server: nginx/1.25.0") == []


def test_the_framework_header_matches_too():
    assert match("x-powered-by: PHP/7.4.3") == ["CVE-2021-21707 (php 7.4.3)"]


def test_a_banner_without_a_version_matches_nothing():
    assert match("server: nginx") == []
    assert match("") == []
    assert match("server: unknownthing/1.0") == []


def test_the_table_is_dated_and_versioned():
    import json
    from pathlib import Path
    raw = json.loads((Path(__file__).resolve().parents[1] / "data" / "cves.json").read_text(encoding="utf-8"))
    assert raw["dated"]
    assert raw["entries"]

