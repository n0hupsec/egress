"""Ticket 23 - reasoning is rendered, brief collapses it, json keeps it."""
import pytest

from egress import app, pipeline
from egress.analyze import extract
from egress.collect.transport import Response
from egress.state import Machine

BASE = "https://dmz.example"
BODY = '<a href="/api/v1/users">x</a>'


def _machine():
    machine = Machine()
    machine.is_root = True
    machine.iface = "eth0"
    machine.has_route = True
    return machine


def _run(monkeypatch, fmt="md", brief=False):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")
    pages = {
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, BODY),
    }
    return app.run(
        BASE,
        machine=_machine(),
        transport=lambda url: pages.get(url, Response(url, 404, {}, "")),
        fmt=fmt,
        color=False,
        brief=brief,
    )


# --- acceptance 4: the md report shows the reasoning ---------------------
def test_md_shows_observed_inference_and_bridge(monkeypatch):
    out = _run(monkeypatch).text
    assert "observed:" in out
    assert "inference:" in out
    assert "bridge:" in out


def test_md_shows_open_questions(monkeypatch):
    assert "open:" in _run(monkeypatch).text


# --- acceptance 5: brief collapses it, command stays --------------------
def test_brief_removes_the_reasoning(monkeypatch):
    out = _run(monkeypatch, brief=True).text
    assert "inference:" not in out
    assert "observed:" not in out
    assert "    $ " in out


# --- acceptance 6: json keeps it ---------------------------------------
def test_json_keeps_the_reasoning(monkeypatch):
    data = _run(monkeypatch, fmt="json").data
    assert data["candidates"][0]["razonamiento"]["inference"]


# --- acceptance 3: bare hostnames need a real context ------------------
def test_word_tail_is_not_a_host_context():
    assert extract.internal_hostnames("width=device-width") == []


def test_single_letter_context_still_works():
    assert [value for _, value in extract.internal_hostnames('h="db01"')] == ["db01"]