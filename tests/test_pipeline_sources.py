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
        if url not in self.pages:
            raise OSError("no route")
        return self.pages[url]


def _visitor(log):
    return Recorder({
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, '<a href="/api/v1">x</a>'),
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
def test_visitor_is_still_capped_at_two():
    log = []
    source = Recorder({CRT: Response("", 200, {}, "[]")}, log)
    pipeline.collect(BASE, _visitor(log), sources_transport=source)
    assert len([url for url in log if url.startswith(BASE)]) == 2


# --- acceptance 6: without a source transport nothing extra happens ------
def test_without_sources_no_extra_calls():
    log = []
    pipeline.collect(BASE, _visitor(log))
    assert all(url.startswith(BASE) for url in log)