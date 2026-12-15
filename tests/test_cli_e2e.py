"""Ticket 07a - CLI skeleton and wiring, fake transport. Run: python -m pytest

Contract exercised here:
  egress.cli.main(argv) -> int, no print, one sys.stdout.write on success.
  egress.app.run(url, *, machine, transport, fmt, color) walks the state machine.
  Fake transport lives in egress/fixtures and returns a fixed IP + 4 observations.
"""
import io
import json
import os
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

import egress.app as app
import egress.cli as cli
import egress.guards as guards
from egress.errors import PartitionError
from egress.fixtures.fake import _DATA, FakeTransport
from egress.state import Machine

URL = "https://dmz.example"
DATA = _DATA
DIRECT = next(
    o for o in DATA["observations"]
    if o["has_direct_observation"]
    and not o["heuristic_only"]
    and int(o["alternatives_unresolved"]) == 0
)
HEURISTIC = next(o for o in DATA["observations"] if o["heuristic_only"])


def _fake_transport():
    return FakeTransport()


def _run_cli(argv):
    argv = list(argv) + ([] if "--transport" in argv else ["--transport", "fake"])
    argv += [] if "--no-sources" in argv else ["--no-sources"]
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _one_line_error(err, code_name):
    lines = err.strip().splitlines()
    assert len(lines) == 1, err
    assert code_name in lines[0]
    assert "Traceback" not in err


# --- acceptance 1/2: default report, direct item green with [+] ---------------
def test_default_run_emits_main_and_candidates():
    code, out, err = _run_cli([URL])
    assert code == 0
    assert err == ""
    assert "MAIN" in out
    assert "CANDIDATES" in out


def test_direct_item_is_green_with_plus_marker():
    code, out, _ = _run_cli([URL])
    assert code == 0
    line = next(ln for ln in out.splitlines() if DIRECT["id"] in ln)
    assert "[+]" in line
    assert "\x1b[32m" in line


# --- acceptance 3: heuristic item is a candidate with why/promote -------------
def test_heuristic_item_is_candidate_with_why_and_promote():
    code, out, _ = _run_cli([URL, "--format", "json"])
    assert code == 0
    data = json.loads(out)
    assert DIRECT["id"] in {i["id"] for i in data["main"]}
    cand = next(c for c in data["candidates"] if c["id"] == HEURISTIC["id"])
    assert cand["why_unverified"]
    assert cand["promote_if"]
    assert HEURISTIC["id"] not in {i["id"] for i in data["main"]}


# --- acceptance 4/5: json and no-color ---------------------------------------
def test_json_parses_and_keeps_both_lists():
    code, out, _ = _run_cli([URL, "--format", "json"])
    assert code == 0
    data = json.loads(out)
    assert data["main"]
    assert data["candidates"]
    assert "truncation" in data


def test_no_color_drops_escapes_and_keeps_marker():
    code, out, _ = _run_cli([URL, "--no-color"])
    assert code == 0
    assert "\x1b[" not in out
    assert "[+]" in out


# --- acceptance 6: budget 0 with --confirm still reports ---------------------
def test_budget_zero_confirm_still_emits_report():
    code, out, err = _run_cli([URL, "--budget", "0", "--confirm"])
    assert code == 0
    assert err == ""
    assert "MAIN" in out and "CANDIDATES" in out


# --- acceptance 7: usage errors are argparse exit 2 --------------------------
@pytest.mark.parametrize("argv", [
    ["dmz.example"],
    ["ftp://dmz.example"],
    [URL, "--format", "xml"],
])
def test_usage_errors_exit_2(argv):
    err = io.StringIO()
    with redirect_stderr(err), pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


# --- acceptance 10: --help exits 0 without a report --------------------------
def test_help_exits_zero_without_report():
    out = io.StringIO()
    with redirect_stdout(out), pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "MAIN" not in out.getvalue()
    assert "CANDIDATES" not in out.getvalue()


# --- acceptance 8/9: exact EgressError exit codes, one-line stderr -----------
def test_exit_3_not_root(monkeypatch):
    monkeypatch.setattr(cli, "_root_flag", lambda: None)
    monkeypatch.setattr(guards, "_real_root", lambda: False)
    code, out, err = _run_cli([URL])
    assert code == 3
    assert out == ""
    _one_line_error(err, "E_NOT_ROOT")


def test_platform_without_euid_skips_root_guard(monkeypatch):
    # Windows has no euid, so root cannot be decided there and is not enforced.
    monkeypatch.delattr(os, "geteuid", raising=False)
    monkeypatch.setattr(guards, "_real_root", lambda: False)
    assert cli._root_flag() is True
    code, out, err = _run_cli([URL])
    assert code == 0
    assert err == ""
    assert "MAIN" in out


def test_exit_4_no_route(monkeypatch):
    monkeypatch.setattr(guards, "_real_default_route", lambda: False)
    code, out, err = _run_cli([URL])
    assert code == 4
    assert out == ""
    _one_line_error(err, "E_NO_ROUTE")


def test_exit_4_no_route_json_has_empty_stdout(monkeypatch):
    monkeypatch.setattr(guards, "_real_iface", lambda: None)
    code, out, err = _run_cli([URL, "--format", "json"])
    assert code == 4
    assert out == ""
    _one_line_error(err, "E_NO_ROUTE")


def test_exit_5_select_empty(monkeypatch):
    class EmptyTransport:
        def resolve(self, url):
            return "203.0.113.10"

        def analyze(self, url, ip):
            return []

    monkeypatch.setattr(app, "load_transport", lambda name, iface=None, proxy="", user_agent="", referer="", impersonate="", ca_bundle="", insecure=False: EmptyTransport())
    monkeypatch.setattr(cli, "_reads_runner", lambda: (lambda script: ""))
    code, out, err = _run_cli([URL])
    assert code == 5
    assert out == ""
    _one_line_error(err, "E_SELECT_EMPTY")


def test_exit_5_select_empty_force_reports(monkeypatch):
    class EmptyTransport:
        def resolve(self, url):
            return "203.0.113.10"

        def analyze(self, url, ip):
            return []

    monkeypatch.setattr(app, "load_transport", lambda name, iface=None, proxy="", user_agent="", referer="", impersonate="", ca_bundle="", insecure=False: EmptyTransport())
    code, out, err = _run_cli([URL, "--force"])
    assert code == 0
    assert err == ""
    assert "MAIN" in out


def test_exit_6_no_report(monkeypatch):
    monkeypatch.setattr(app, "render", lambda *a, **k: None)
    code, out, err = _run_cli([URL])
    assert code == 6
    assert out == ""
    _one_line_error(err, "E_NO_REPORT")


def test_exit_7_partition(monkeypatch):
    def boom(*a, **k):
        raise PartitionError("forced partition failure")

    monkeypatch.setattr(app, "partition", boom)
    code, out, err = _run_cli([URL])
    assert code == 7
    assert out == ""
    _one_line_error(err, "E_PARTITION")


def test_exit_8_observe_window(monkeypatch):
    monkeypatch.setattr(Machine, "observe_host", lambda self: None)
    code, out, err = _run_cli([URL])
    assert code == 8
    assert out == ""
    _one_line_error(err, "E_OBSERVE_WINDOW")


def test_unclassified_error_is_exit_1_without_traceback(monkeypatch):
    class BoomTransport:
        def resolve(self, url):
            raise RuntimeError("boom")

        def analyze(self, url, ip):
            return []

    monkeypatch.setattr(app, "load_transport", lambda name, iface=None, proxy="", user_agent="", referer="", impersonate="": BoomTransport())
    code, out, err = _run_cli([URL])
    assert code == 1
    assert out == ""
    _one_line_error(err, "E_PANIC")




def test_negative_budget_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([URL, "--budget", "-5", "--transport", "fake"])
    assert exc.value.code == 2
    assert "budget" in capsys.readouterr().err

# --- run() wiring: states, order of stages, report-only default --------------
def test_run_walks_full_state_path_with_confirm(monkeypatch):
    monkeypatch.setattr(app.probe_connect, "scan", lambda *a, **k: ((), ()))
    machine = Machine(confirm=True, budget=10)
    result = app.run(
        URL, machine=machine, transport=_fake_transport(), fmt="md", color=False
    )
    assert result.fmt == "md"
    assert machine.state == "EXIT"
    assert machine.closed is True
    states = [state for state, _ in machine.timeline]
    assert states == [
        "RECON_EXT", "RESOLVE", "CLASSIFY", "OBSERVE_HOST", "ANALYZE",
        "PLAN", "PROBE", "SELECT", "REPORT", "EXIT",
    ]


def test_run_report_only_is_default_path():
    machine = Machine()
    result = app.run(
        URL, machine=machine, transport=_fake_transport(), fmt="json", color=False
    )
    assert result.fmt == "json"
    assert machine.state == "EXIT"
    assert "PROBE" not in [state for state, _ in machine.timeline]


# --- acceptance: SPEC ?23 thin notice when MAIN < 3 and candidates exist -----
def test_thin_main_notice_is_rendered_in_md():
    code, out, _ = _run_cli([URL])
    assert code == 0
    assert "main list thin, review candidates" in out


def test_thin_main_notice_is_present_in_json():
    code, out, _ = _run_cli([URL, "--format", "json"])
    assert code == 0
    data = json.loads(out)
    assert "main list thin, review candidates" in data["header"]["warnings"]


# --- acceptance 11: no print( in the CLI source ------------------------------
def test_cli_source_has_no_print_call():
    source = Path(cli.__file__).read_text(encoding="utf-8")
    assert "print(" not in source
# --- round 2: header block, warnings, brief, clock, topology, honeypot -------
import re
from types import SimpleNamespace

ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
RANKS = {"unknown": -1, "none": -1, "V0": 0, "V1": 1, "V2": 2, "V3": 3, "V4": 4}


def _json(argv):
    code, out, err = _run_cli(argv)
    assert code == 0, err
    return json.loads(out)


def test_header_is_present_in_markdown():
    code, out, err = _run_cli([URL])
    assert code == 0, err
    assert f"target: {URL}" in out
    assert "forensic:" in out
    assert out.index("target:") < out.index("MAIN\n")


def test_header_is_present_in_json():
    header = _json([URL, "--format", "json"])["header"]
    for name in (
        "target", "ip", "forensic", "topology", "branches", "timestamp", "warnings"
    ):
        assert name in header
    assert header["target"] == URL


def test_thin_main_and_low_confidence_warnings_both_appear():
    data = _json([URL, "--format", "json"])
    warnings = data["header"]["warnings"]
    assert "main list thin, review candidates" in warnings
    total = len(data["main"]) + len(data["candidates"])
    if total and len(data["main"]) / total < 0.3:
        assert warnings[1].startswith("low-confidence run")
    else:
        assert warnings == ["main list thin, review candidates"]


def test_brief_keeps_command_and_plus_marker():
    _, full, _ = _run_cli([URL])
    assert DIRECT["hypothesis"] in full
    code, out, err = _run_cli([URL, "--brief"])
    assert code == 0, err
    assert "    $ " in out
    assert "[+]" in out
    assert DIRECT["hypothesis"] not in out


def test_timestamp_is_not_the_frozen_constant(monkeypatch):
    stamps = []
    for epoch in (1_700_000_000.0, 1_700_000_042.0):
        machine = Machine()
        machine.clock = lambda e=epoch: e
        result = app.run(
            URL, machine=machine, transport=_fake_transport(), fmt="json", color=False
        )
        stamps.append(result.data["header"]["timestamp"])
    assert stamps[0] == "2023-11-14T22:13:20Z"
    assert stamps[1] == "2023-11-14T22:14:02Z"
    assert all(ISO_Z.match(s) for s in stamps)


def test_unknown_topology_emits_both_branches(monkeypatch):
    stub = SimpleNamespace(klass="unknown", branches=("A", "B"))
    monkeypatch.setattr(app, "classify_topology", lambda a, b: stub)
    header = _json([URL, "--format", "json"])["header"]
    assert header["topology"] == "unknown"
    assert header["branches"] == ["A", "B"]


def test_high_honeypot_scales_p_and_caps_veracity_at_v2(monkeypatch):
    baseline = _json([URL, "--format", "json"])
    monkeypatch.setattr(
        app,
        "compute_honeypot",
        lambda obs: SimpleNamespace(level="high", p_multiplier=0.5),
    )
    data = _json([URL, "--format", "json"])
    raw = {o["id"]: o for o in DATA["observations"]}
    assert len(data["main"]) == len(baseline["main"])
    for row in data["main"]:
        for key in ("via", "service", "cred"):
            assert row["p"][key] == pytest.approx(raw[row["id"]]["p"][key] * 0.5)
    for row in data["main"] + data["candidates"]:
        assert RANKS[row["veracity"]] <= RANKS["V2"]


# --- wiring: the collaborators app.run needs are actually passed -----------
def test_main_wires_reads_engagement_and_sources(monkeypatch):
    seen = {}

    class Result:
        fmt = "md"
        text = "ok"
        data = {}

    def fake_run(url, **kwargs):
        seen.update(kwargs)
        seen["url"] = url
        return Result()

    monkeypatch.setattr(cli.app, "run", fake_run)
    code = cli.main([URL, "--ref", "ENG-1", "--transport", "fake"])
    assert code == 0
    assert seen["engagement"] == "ENG-1"
    assert callable(seen["reads"])
    assert seen["sources_transport"] is not None
    assert callable(seen["executor"])


def test_no_sources_drops_the_harvest(monkeypatch):
    seen = {}

    class Result:
        fmt = "md"
        text = "ok"
        data = {}

    def fake_run(url, **kwargs):
        seen.update(kwargs)
        return Result()

    monkeypatch.setattr(cli.app, "run", fake_run)
    code = cli.main([URL, "--no-sources", "--transport", "fake"])
    assert code == 0
    assert seen["sources_transport"] is None
    assert seen["executor"] is None


def test_a_missing_shell_degrades_to_empty_output(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError("no sh")

    monkeypatch.setattr(subprocess, "run", boom)
    assert cli._shell(["sh", "-c", "true"]) == ""


def test_candidates_do_not_share_one_why_unverified():
    data = _json([URL, "--format", "json"])
    reasons = [c["why_unverified"] for c in data["candidates"]]
    assert len(set(reasons)) > 1

def test_a_failure_after_start_panics_and_keeps_exit_1(monkeypatch):
    def boom(*a, **k):
        raise ValueError("boom")

    monkeypatch.setattr(app, "run", boom)
    code, out, err = _run_cli([URL])
    assert code == 1
    assert "E_PANIC" in err


def test_a_failure_before_start_keeps_its_own_code(monkeypatch):
    from egress.errors import E_NOT_ROOT

    def boom(*a, **k):
        raise E_NOT_ROOT("no root")

    monkeypatch.setattr("egress.state.guards.ensure_runtime", boom)
    code, out, err = _run_cli([URL])
    assert code == 3
    assert "E_PANIC" not in err


def test_a_panic_lands_in_the_timeline_and_closes(monkeypatch):
    created = []
    real = cli.Machine

    def factory(*a, **k):
        machine = real(*a, **k)
        created.append(machine)
        return machine

    def boom(*a, **k):
        raise ValueError("boom")

    monkeypatch.setattr(cli, "Machine", factory)
    monkeypatch.setattr(app, "run", boom)
    _run_cli([URL])
    assert created and created[0].panicked is True
    assert created[0].closed is True
    assert created[0].timeline[-1][0] == "PANIC"


def test_topology_a_needs_a_real_signal_not_a_class_a_row(monkeypatch):
    monkeypatch.setattr("egress.infer.topology_signals.a_signals", lambda batch: [])
    data = _json([URL, "--format", "json"])
    assert data["header"]["topology"] != "A"
    assert "A" not in data["header"]["branches"]


def test_topology_a_appears_with_a_real_signal(monkeypatch):
    monkeypatch.setattr("egress.infer.topology_signals.a_signals", lambda batch: ["rfc1918"])
    data = _json([URL, "--format", "json"])
    assert data["header"]["topology"] == "A"
    assert data["header"]["branches"] == ["A"]


def test_the_flag_default_does_not_cap_confirm():
    # 10 is the flag default, not a user ceiling; with --confirm the profile decides
    # (6 for an unknown role, 30 otherwise), so the total must leave 10 behind.
    assert _json([URL, "--confirm", "--format", "json"])["header"]["budget_total"] != 10


def test_an_explicit_budget_still_caps_confirm():
    assert _json([URL, "--confirm", "--budget", "4", "--format", "json"])["header"]["budget_total"] == 4


def test_a_panic_says_what_already_left(monkeypatch):
    def boom(*a, **k):
        raise ValueError("boom")

    monkeypatch.setattr(app, "run", boom)
    code, out, err = _run_cli([URL])
    assert code == 1
    assert "already out" in err
    assert len(err.strip().splitlines()) == 1


def test_engagement_is_an_alias_of_ref(monkeypatch):
    seen = {}

    class Result:
        fmt = "md"
        text = "ok"
        data = {}

    def fake_run(url, **kwargs):
        seen.update(kwargs)
        return Result()

    monkeypatch.setattr(cli.app, "run", fake_run)
    assert cli.main([URL, "--engagement", "ENG-2", "--transport", "fake"]) == 0
    assert seen["engagement"] == "ENG-2"


def test_jitter_accepts_a_window(monkeypatch):
    class EmptyTransport:
        def resolve(self, url):
            return "203.0.113.10"

        def analyze(self, url, ip):
            return []

    monkeypatch.setattr(app, "load_transport", lambda name, iface=None, proxy="", user_agent="", referer="", impersonate="", ca_bundle="", insecure=False: EmptyTransport())
    monkeypatch.setattr(cli, "_reads_runner", lambda: (lambda script: ""))
    code, out, err = _run_cli([URL, "--jitter", "0-3"])
    assert code == 5
