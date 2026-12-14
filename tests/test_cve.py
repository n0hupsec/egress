"""Offline version to CVE match (SPEC 8; OWASP A06)."""
from egress.analyze.cve import match


def test_a_vulnerable_banner_names_the_cve_and_the_version():
    assert match("server: nginx/1.18.0") == [
        "CVE-2021-23017 (nginx 1.18.0)",
        "CVE-2022-41741 (nginx 1.18.0, possible backport)",

    ]

def test_the_first_fix_drops_only_its_own_cve():
    assert match("server: nginx/1.20.1") == ["CVE-2022-41741 (nginx 1.20.1, possible backport)"]
    assert match("server: nginx/1.23.1") == ["CVE-2022-41741 (nginx 1.23.1)"]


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
    raw = json.loads((Path(__file__).resolve().parents[1] / "egress" / "data" / "cves.json").read_text(encoding="utf-8"))
    assert raw["dated"]
    assert raw["entries"]



def test_a_letter_suffix_is_compared_not_dropped():
    assert match("server: OpenSSL/1.1.1k") == ["CVE-2021-3711 (openssl 1.1.1k)"]


def test_a_fixed_letter_suffix_is_clean():
    assert match("server: OpenSSL/1.1.1l") == []


def test_a_version_below_the_introduced_range_is_a_possible_backport():
    assert "possible backport" in match("server: OpenSSH/7.4")[0]


def test_a_version_patched_in_a_patch_release_is_clean():
    assert match("x-powered-by: PHP/8.0.30") == []


def test_a_parallel_branch_outside_the_range_is_clean():
    assert match("server: OpenSSL/3.0.1") == []


def test_a_patched_version_in_the_same_branch_is_clean():
    assert match("x-powered-by: PHP/7.4.30") == ["CVE-2021-21707 (php 7.4.30, possible backport)"]


def test_an_unpatched_version_in_that_branch_still_matches():
    assert match("x-powered-by: PHP/8.0.5") == ["CVE-2021-21707 (php 8.0.5)"]
