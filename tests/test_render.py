"""Ticket 05b — format, color and caps (SPEC §23 caps, §24 format). Run: python -m pytest

Contract:
  egress.report.render.render(main, candidates, *, fmt="md", color=True) -> RenderResult
  RenderResult: .fmt, .green_ids (frozenset), .main_truncated, .candidates_truncated,
                .truncation_notice (str|None), .text (str|None for md), .data (dict|None for json)
  Caps: 40 MAIN / 60 CANDIDATES, truncation declared.
  Green ONLY in MAIN with a direct observation, no high honeypot, and (preauth or
  interest >=70), always with [+]. Candidates are never green.
"""

import json
from pathlib import Path

import pytest

from egress.report.render import ANSI_GREEN, render

FIX = Path(__file__).parent / "fixtures"
GREEN = json.loads((FIX / "render_green.json").read_text(encoding="utf-8"))


# AC: green only in MAIN with a direct observation, no high honeypot, and (preauth or >=70)
def test_green_rule():
    r = render(GREEN["main"], GREEN["candidates"], fmt="md")
    assert set(r.green_ids) == set(GREEN["expected_green"])


def test_candidates_never_green_even_when_they_meet_the_condition():
    r = render(GREEN["main"], GREEN["candidates"], fmt="md")
    assert "c_meets_but_candidate" not in r.green_ids


# AC: marca textual [+] junto al verde
def test_plus_marker_next_to_green():
    r = render(GREEN["main"], GREEN["candidates"], fmt="md")
    for line in r.text.splitlines():
        if "g_interest" in line or "g_signal" in line:
            assert "[+]" in line
        if "ng_low" in line or "ng_no_obs" in line:
            assert "[+]" not in line


# AC: --no-color
def test_no_color_drops_ansi_but_keeps_plus_marker():
    colored = render(GREEN["main"], GREEN["candidates"], fmt="md", color=True)
    plain = render(GREEN["main"], GREEN["candidates"], fmt="md", color=False)
    assert ANSI_GREEN in colored.text
    assert ANSI_GREEN not in plain.text
    assert "[+]" in plain.text  # textual marker survives --no-color


# AC: --format json|md
def test_format_md_returns_text():
    r = render(GREEN["main"], GREEN["candidates"], fmt="md")
    assert r.fmt == "md"
    assert isinstance(r.text, str)
    assert r.data is None


def test_format_json_returns_data():
    r = render(GREEN["main"], GREEN["candidates"], fmt="json")
    assert r.fmt == "json"
    assert r.data is not None
    assert json.dumps(r.data)  # serializable
    assert {i["id"] for i in r.data["main"]} == {i["id"] for i in GREEN["main"]}


def test_unknown_format_rejected():
    with pytest.raises(ValueError):
        render([], [], fmt="xml")


# AC: topes 40/60 y declaración de truncamiento
def _mk(idp, n):
    return [{"id": f"{idp}{i}", "has_direct_observation": True, "interest": 0,
             "signal": None, "why_unverified": "w", "promote_if": "p"} for i in range(n)]


def test_main_cap_40_declares_truncation():
    r = render(_mk("m", 45), [], fmt="md")
    assert r.main_truncated is True
    assert len([ln for ln in r.text.splitlines() if ln.strip().startswith(("m", "[+]"))]) <= 40 + 5
    assert r.data is None
    assert r.truncation_notice and "40" in r.truncation_notice


def test_candidates_cap_60_declares_truncation():
    r = render([], _mk("c", 65), fmt="json")
    assert r.candidates_truncated is True
    assert len(r.data["candidates"]) == 60
    assert r.truncation_notice and "60" in r.truncation_notice


def test_no_truncation_within_caps():
    r = render(_mk("m", 40), _mk("c", 60), fmt="json")
    assert r.main_truncated is False
    assert r.candidates_truncated is False
    assert r.truncation_notice is None


# Fix 2 [05b]: json carries the full object (every field) plus green/marker and truncation
def test_json_main_items_carry_full_object_plus_green_and_marker():
    r = render(GREEN["main"], GREEN["candidates"], fmt="json")
    by_id = {i["id"]: i for i in r.data["main"]}
    assert by_id["g_interest"]["green"] is True
    assert by_id["g_interest"]["marker"] == "[+]"
    assert by_id["g_interest"]["interest"] == 70          # original field preserved
    assert by_id["ng_low"]["green"] is False
    assert by_id["ng_low"]["marker"] == ""
    assert "truncation" in r.data


def test_json_candidate_keeps_why_unverified_and_promote_if():
    r = render(GREEN["main"], GREEN["candidates"], fmt="json")
    c = next(c for c in r.data["candidates"] if c["id"] == "c_meets_but_candidate")
    assert c["why_unverified"] == "in candidates by partition"
    assert c["promote_if"] == "promoted to MAIN"


# Fix 1 [05b]: md prints id, veracity, interest, [+], why_unverified (candidate),
# the hypothesis line and the command
def test_md_main_item_shows_command_and_candidate_shows_why():
    main = [{"id": "m1", "has_direct_observation": True, "interest": 70, "signal": "preauth",
             "veracity": "V2", "hypothesis": "SSH to jump host",
             "command": "nc -vz 10.0.0.5 22"}]
    cand = [{"id": "c1", "interest": 10, "veracity": "V1", "hypothesis": "maybe reachable",
             "command": "curl -s http://x", "why_unverified": "no probe yet",
             "promote_if": "a probe confirms"}]
    r = render(main, cand, fmt="md")
    assert "nc -vz 10.0.0.5 22" in r.text          # command appears for a MAIN item
    assert "no probe yet" in r.text                # why_unverified appears for a candidate
    head = next(ln for ln in r.text.splitlines() if "m1" in ln)
    assert "V2" in head and "interest=70" in head and "[+]" in head
    assert "SSH to jump host" in r.text


def _strip_ansi(text):
    return text.replace(ANSI_GREEN, "").replace("\x1b[0m", "")


# Fix 1: --no-color returns the same text minus the escapes (line by line)
def test_no_color_is_exactly_colored_minus_escapes():
    main = [{"id": "m1", "has_direct_observation": True, "interest": 70, "signal": "preauth",
             "veracity": "V2", "hypothesis": "h", "command": "cmd one"}]
    cand = [{"id": "c1", "why_unverified": "w", "command": "cmd two"}]
    colored = render(main, cand, fmt="md", color=True)
    plain = render(main, cand, fmt="md", color=False)
    assert _strip_ansi(colored.text) == plain.text
    assert len(colored.text.splitlines()) == len(plain.text.splitlines())


# Fix 1: candidate without why_unverified shows "why_unverified: -"
def test_candidate_without_why_unverified_shows_dash():
    r = render([], [{"id": "c1", "command": "x"}], fmt="md")
    assert "why_unverified: -" in r.text


def test_candidate_empty_why_unverified_shows_dash():
    r = render([], [{"id": "c1", "why_unverified": "", "command": "x"}], fmt="md")
    assert "why_unverified: -" in r.text


# Fix 1: an item without id does not blow up the render
def test_item_without_id_renders():
    r = render([{"has_direct_observation": True, "interest": 5}], [], fmt="md")
    assert "MAIN" in r.text  # no KeyError


# Fix 1: an item without command renders (no command line)
def test_item_without_command_ok():
    r = render([{"id": "m1", "has_direct_observation": True, "interest": 5}], [], fmt="md")
    assert "m1" in r.text
    assert "$ " not in r.text


# Fix 1: a 200-char command survives intact (never truncated inside a block)
def test_long_command_is_intact():
    cmd = "nc -vz " + "a" * 193  # 200 chars total
    assert len(cmd) == 200
    r = render([{"id": "m1", "has_direct_observation": True, "interest": 0, "command": cmd}],
               [], fmt="md")
    assert cmd in r.text


def test_the_legend_explains_the_marker_and_v1():
    r = render([], [], fmt="md", header={})
    assert "legend:" in r.text
    assert "not mean reachable" in r.text


def test_json_carries_the_legend():
    r = render([], [], fmt="json", header={})
    assert "not mean reachable" in " ".join(r.data["legend"])


# SPEC 24: green needs a door, not a hint
from egress.report.render import _green_eligible


def test_green_needs_70_without_preauth():
    assert _green_eligible({"has_direct_observation": True, "signal": None, "interest": 70}) is True
    assert _green_eligible({"has_direct_observation": True, "signal": None, "interest": 69}) is False


def test_high_honeypot_is_never_green():
    assert _green_eligible({"has_direct_observation": True, "signal": "preauth", "interest_inputs": {"honeypot": "high"}}) is False


def test_medium_honeypot_can_still_be_green():
    assert _green_eligible({"has_direct_observation": True, "signal": "preauth", "interest_inputs": {"honeypot": "medium"}}) is True


def test_no_observation_never_green_even_with_preauth_and_100():
    assert _green_eligible({"has_direct_observation": False, "signal": "preauth", "interest": 100}) is False

def test_a_declared_row_says_which_static_declared_it():
    item = {"id": "m1", "kind": "js_endpoint", "value": "https://a.example/security",
            "declared": "https://a.example/security.txt", "interest": 5,
            "command": "curl -s https://a.example/security"}
    r = render([item], [], fmt="md")
    assert "declared in security.txt" in r.text
    assert "declared: https://a.example/security.txt" in r.text


def test_a_route_without_a_static_still_reads_endpoint():
    r = render([{"id": "m1", "kind": "js_endpoint", "value": "/api/v1/users"}], [], fmt="md")
    assert "declared" not in r.text
    row = next(ln for ln in r.text.splitlines() if "/api/v1/users" in ln)
    assert row.split("|")[-2].strip() == "endpoint"


def test_json_carries_the_declaring_static():
    item = {"id": "m1", "kind": "js_endpoint", "value": "x",
            "declared": "https://a.example/sitemap.xml"}
    r = render([item], [], fmt="json")
    assert r.data["main"][0]["declared"] == "https://a.example/sitemap.xml"

def test_a_cross_host_declaration_names_its_host():
    item = {"id": "m1", "kind": "js_endpoint", "value": "https://docs.example/manual",
            "declared": "https://a.example/sitemap.xml", "url": "https://docs.example/manual"}
    r = render([item], [], fmt="md")
    assert "declared in sitemap.xml (a.example)" in r.text


def test_a_same_host_declaration_does_not_repeat_the_host():
    item = {"id": "m1", "kind": "js_endpoint", "value": "https://a.example/security",
            "declared": "https://a.example/security.txt", "url": "https://a.example/security"}
    r = render([item], [], fmt="md")
    assert "declared in security.txt" in r.text
    assert "(a.example)" not in r.text
