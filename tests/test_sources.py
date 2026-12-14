"""Ticket 17 - passive sources, dedupe, degradation and hardening."""
import pathlib

import json

from egress.collect import sources
from egress.collect.transport import Response

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
DOMAIN = "example.com"


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.pages.get(url, Response(url, 404, {}, ""))


def _transport():
    return Fake({
        sources.CRT_URL.format(domain=DOMAIN): Response("", 200, {}, _fixture("sources_crt.json")),
        sources.CDX_URL.format(domain=DOMAIN): Response("", 200, {}, _fixture("sources_cdx.json")),
        sources.GITHUB_URL.format(domain=DOMAIN): Response("", 200, {}, _fixture("sources_github.json")),
    })


# --- acceptance 1: each source parses its fixture ---------------------------
def test_crt_sh_returns_subdomains_without_the_wildcard():
    harvest = sources.Harvest()
    sources.crt_sh(_transport(), DOMAIN, harvest)
    assert "admin.example.com" in harvest.hosts
    assert "dev.example.com" in harvest.hosts
    assert all(not host.startswith("*") for host in harvest.hosts)


def test_wayback_returns_paths():
    harvest = sources.Harvest()
    sources.wayback(_transport(), DOMAIN, harvest)
    assert "/api/v1" in harvest.paths


def test_github_returns_urls():
    harvest = sources.Harvest()
    sources.github(_transport(), DOMAIN, harvest)
    assert "github.com" in harvest.hosts


# --- acceptance 2: dedupe by host and path --------------------------------
def test_repeated_urls_collapse():
    harvest = sources.Harvest()
    sources.wayback(_transport(), DOMAIN, harvest)
    assert harvest.paths.count("/admin/x") == 1


# --- acceptance 3: a failing source is noted, the rest continue -----------
def test_a_failing_source_is_noted_and_the_others_run():
    transport = Fake({
        sources.CDX_URL.format(domain=DOMAIN): Response("", 200, {}, _fixture("sources_cdx.json")),
    })
    harvest = sources.run(transport, DOMAIN)
    assert any(note.startswith("crt.sh") for note in harvest.notes)
    assert "/api/v1" in harvest.paths


# --- acceptance 4: missing or broken tools degrade ------------------------
def test_missing_executor_is_noted():
    harvest = sources.run(_transport(), DOMAIN)
    assert "gau: no executor" in harvest.notes
    assert "waybackurls: no executor" in harvest.notes


def test_broken_executor_is_noted():
    def executor(name, domain):
        raise OSError("boom")

    harvest = sources.run(_transport(), DOMAIN, executor)
    assert any(note.startswith("gau: boom") for note in harvest.notes)


def test_executor_output_is_parsed():
    def executor(name, domain):
        return "http://dmz.example/from-tool"

    harvest = sources.run(_transport(), DOMAIN, executor)
    assert "/from-tool" in harvest.paths


# --- acceptance 5: passive sources never touch the packet counter ---------
def test_harvest_has_no_packet_counter():
    harvest = sources.run(_transport(), DOMAIN)
    assert not hasattr(harvest, "packets")


# --- acceptance 6: hardening keeps internal hosts only -------------------
def test_hardening_discards_public_hosts():
    harvest = sources.Harvest()
    harvest.add("http://10.0.0.5/x")
    harvest.add("http://www.example.com/")
    assert sources.internal(harvest) == ("10.0.0.5",)


def test_a_transport_failure_is_a_note_not_an_exception():
    from egress.collect.transport import TransportError

    def boom(url):
        raise TransportError("down")

    harvest = sources.run(boom, "dmz.example", None)
    assert any("crt.sh" in note for note in harvest.notes)


def test_a_name_that_merely_ends_with_the_domain_is_dropped():
    body = json.dumps([{"name_value": "notexample.com"},
                       {"name_value": "real.example.com"}])
    transport = lambda url: Response(url, 200, {}, body)
    harvest = sources.Harvest()
    sources.crt_sh(transport, "example.com", harvest)
    assert harvest.hosts == ("real.example.com",)


def test_the_cdx_header_row_is_not_a_host():
    body = json.dumps([["original"], ["http://example.com/a"]])
    transport = lambda url: Response(url, 200, {}, body)
    harvest = sources.Harvest()
    sources.wayback(transport, "example.com", harvest)
    assert "original" not in harvest.hosts


def test_a_hostile_url_does_not_raise():
    assert sources._normalise("http://[::1") is None


def test_a_truncated_source_body_is_noted():
    transport = lambda url: Response(url, 200, {}, "{", truncated=True)
    harvest = sources.Harvest()
    sources.crt_sh(transport, "example.com", harvest)
    assert any("truncated" in note for note in harvest.notes)
