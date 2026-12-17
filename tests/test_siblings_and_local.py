"""F4.2/F4.3: siblings classify subdomains, not the target; local hosts survive."""
from egress import pipeline
from egress.analyze import extract
from egress.collect import sources
from egress.collect.transport import Response

BASE = "https://corp.com"


def test_a_staging_subdomain_is_marked_with_siblings():
    values = extract.internal_hostnames("see staging.corp.com", ("corp.com",))
    assert values == [("staging_hostname", "staging.corp.com")]


def test_the_target_apex_is_not_internal():
    values = extract.internal_hostnames("https://corp.com/style.css", ("corp.com",))
    assert ("internal_hostname", "corp.com") not in values


def test_the_apex_is_not_internal_from_sources():
    harvest = sources.Harvest()
    harvest.add("http://corp.com/")
    harvest.add("http://staging.corp.com/")
    assert sources.internal(harvest, ("corp.com",)) == ("staging.corp.com",)


def test_pipeline_passes_siblings_to_analyze(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, resolver=None: "203.0.113.10")

    def transport(url):
        if url.endswith("/robots.txt"):
            return Response(url, 200, {}, "see staging.corp.com")
        return Response(url, 404, {}, "")

    stages = pipeline.collect(BASE, transport)
    assert any(f.kind == "staging_hostname" for f in stages.findings)


def test_a_local_host_survives_the_shape_filter():
    found = extract.js_endpoints("see https://git.corp.local/repo", "https://dmz.example/")
    assert "https://git.corp.local/repo" in found


def test_a_public_host_without_api_shape_is_dropped():
    found = extract.js_endpoints("see https://angular.dev/x", "https://dmz.example/")
    assert "https://angular.dev/x" not in found
