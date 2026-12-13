"""Ticket 21 - reasoning is filled, bridged and validated."""
from types import SimpleNamespace

import pytest

from egress import app, pipeline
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


def _run(monkeypatch):
    monkeypatch.setattr(pipeline, "resolve_host", lambda url, r=None: "203.0.113.10")
    pages = {
        BASE + "/robots.txt": Response("", 200, {}, ""),
        BASE + "/sitemap.xml": Response("", 200, {}, BODY),
    }
    return app.run(
        BASE, machine=_machine(), transport=lambda url: pages.get(url, Response(url, 404, {}, "")), fmt="json", color=False
    )


def _rows(monkeypatch):
    result = _run(monkeypatch)
    return result.data["main"] + result.data["candidates"]


def _observation():
    return SimpleNamespace(kind="js_endpoint", source="https://dmz.example", id="ev-1")


# --- acceptance 1, 2 and 3: inference and its bridge ---------------------
def test_every_hypothesis_has_inference(monkeypatch):
    rows = _rows(monkeypatch)
    assert rows
    assert all(row["reasoning"]["inference"] for row in rows)


def test_inference_is_capped_at_two():
    raw = {"inference": ["a", "b", "c"]}
    reasoning = app._reasoning(raw, _observation(), "2026-01-01T00:00:00Z")
    assert reasoning["inference"] == ["a", "b"]


def test_inference_always_has_a_bridge(monkeypatch):
    rows = _rows(monkeypatch)
    assert all(row["reasoning"]["bridging_assumption"] for row in rows)


# --- acceptance 4 and 5: change map and questions ------------------------
def test_change_map_is_filled(monkeypatch):
    rows = _rows(monkeypatch)
    for row in rows:
        change = row["reasoning"]["what_would_change_it"]
        assert change["downgrade"] and change["upgrade"]


def test_there_is_always_a_question(monkeypatch):
    rows = _rows(monkeypatch)
    assert all(row["reasoning"]["open_questions"] for row in rows)


# --- acceptance 6: observed stays a stamped fact -------------------------
def test_observed_is_a_fact_with_source_and_stamp(monkeypatch):
    rows = _rows(monkeypatch)
    for row in rows:
        observed = row["reasoning"]["observed"]
        assert observed and observed[0]["kind"] == "fact"
        assert observed[0]["src"] and observed[0]["timestamp"]


def test_raw_reasoning_is_respected():
    raw = {
        "inference": ["inferencia propia"],
        "bridging_assumption": "puente propio",
        "open_questions": ["pregunta propia"],
    }
    reasoning = app._reasoning(raw, _observation(), "2026-01-01T00:00:00Z")
    assert reasoning["inference"] == ["inferencia propia"]
    assert reasoning["bridging_assumption"] == "puente propio"
    assert reasoning["open_questions"] == ["pregunta propia"]


def test_the_key_is_reasoning_and_not_the_spanish_word(monkeypatch):
    rows = _rows(monkeypatch)
    assert all("reasoning" in row for row in rows)
    assert all("razonamiento" not in row for row in rows)
