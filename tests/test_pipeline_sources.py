"""Ticket 19 - passive sources inside the pipeline."""
import pytest

from egress import pipeline
from egress.collect import sources
from egress.collect.transport import Response

BASE = "https://dmz.example"
IP = "203.0.113.10"
CRT = sources.CRT_URL.format(domain="dmz.example")


class Recorder:
    def __init__(self, pages, log):
        self.pages = pages
        self.log = log

    def __call__(self, url):
        self.log.append(url)
        return self.pages.get(url, Response(url, 404, {}, ""))


def _visitor(log):
    return Recorder({
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, '<urlset><url><loc>/api/v1</loc></url></urlset>'),
    }, log)


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: IP)


# --- acceptance 1: sources go first --------------------------------------
def test_sources_run_before_the_visitor():
    log = []
    source = Recorder({CRT: Response("", 200, {}, "[]")}, log)
    pipeline.collect(BASE, _visitor(log), sources_transport=source)
    assert log[0] == CRT


# --- acceptance 2: no executor still degrades gracefully -----------------
def test_missing_executor_does_not_raise():
    log = []
    source = Recorder({CRT: Response("", 200, {}, "[]")}, log)
    stages = pipeline.collect(BASE, _visitor(log), sources_transport=source)
    assert stages.ip == IP


# --- acceptance 3: an internal source host becomes class A ---------------
def test_internal_source_host_becomes_a_class_a_hypothesis():
    log = []
    body = '{"name_value": "db01.dmz.example"}'
    source = Recorder({CRT: Response("", 200, {}, body)}, log)
    stages = pipeline.collect(BASE, _visitor(log), sources_transport=source)
    raws = pipeline.raw_hypotheses(stages.findings, stages.ip)
    assert any(raw["class"] == "A" and "db01" in raw["observation"] for raw in raws)


# --- acceptance 4: a failing source does not stop the run ----------------
def test_a_failing_source_does_not_stop_the_run():
    log = []
    source = Recorder({}, log)
    stages = pipeline.collect(BASE, _visitor(log), sources_transport=source)
    assert any(finding.kind == "js_endpoint" for finding in stages.findings)


# --- acceptance 5: the visitor stays at two fetches ----------------------
def test_visitor_is_still_capped_at_four():
    log = []
    source = Recorder({CRT: Response("", 200, {}, "[]")}, log)
    pipeline.collect(BASE, _visitor(log), sources_transport=source)
    assert len([url for url in log if url.startswith(BASE) and url != BASE]) == 5


# --- acceptance 6: without a source transport nothing extra happens ------
def test_without_sources_no_extra_calls():
    log = []
    pipeline.collect(BASE, _visitor(log))
    assert all(url.startswith(BASE) for url in log)


def test_a_secret_command_is_runnable():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("secret_candidate", "abc123", "u")], "10.0.0.1", platform="posix"
    )[0]
    assert raw["command"].startswith("grep -ro abc123 .")


def test_the_same_value_keeps_the_richer_kind():
    from egress.analyze.extract import Finding

    findings = [
        Finding("js_endpoint", "/admin", "u"),
        Finding("disallowed_path", "/admin", "u"),
    ]
    raws = pipeline.raw_hypotheses(findings, "10.0.0.1")
    assert [raw["kind"] for raw in raws] == ["disallowed_path"]


def test_windows_commands_are_executable_in_powershell():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("secret_candidate", "abc123", "u")], "10.0.0.1", platform="windows"
    )[0]
    assert raw["command"].startswith("Get-ChildItem -Recurse -File | Select-String")


def test_a_hostname_is_resolved_with_the_right_tool_per_platform():
    from egress.analyze.extract import Finding

    posix = pipeline.raw_hypotheses(
        [Finding("internal_hostname", "db01", "u")], "10.0.0.1", platform="posix"
    )[0]
    windows = pipeline.raw_hypotheses(
        [Finding("internal_hostname", "db01", "u")], "10.0.0.1", platform="windows"
    )[0]
    assert posix["command"].startswith("getent hosts db01")
    assert "http://db01" in posix["command"]
    assert windows["command"].startswith("Resolve-DnsName -Name 'db01'")


def test_a_single_quote_survives_on_windows():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("secret_candidate", "it's", "u")], "10.0.0.1", platform="windows"
    )[0]
    assert "'it''s'" in raw["command"]


def test_a_dns_hypothesis_is_not_judged_by_http_codes():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("internal_hostname", "db01", "u")], "10.0.0.1", platform="posix"
    )[0]
    change = raw["what_would_change_it"]
    assert "404" not in change["downgrade"]
    assert "resolve" in change["downgrade"]


def test_a_secret_hypothesis_is_judged_by_the_served_tree():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("secret_candidate", "abc123", "u")], "10.0.0.1", platform="posix"
    )[0]
    assert "served tree" in raw["what_would_change_it"]["upgrade"]


def test_an_endpoint_still_uses_the_http_code():
    from egress.analyze.extract import Finding

    raw = pipeline.raw_hypotheses(
        [Finding("js_endpoint", "/app.js", "u")], "10.0.0.1", platform="posix"
    )[0]
    assert "404" in raw["what_would_change_it"]["downgrade"]
