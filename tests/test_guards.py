"""Ticket 06 — states and guards (SPEC §6, §4, §5). Run: python -m pytest

CONFORMANCE: a PROBE action without `affects` is not scheduled.
Runtime resolvers are stubbed healthy by conftest; reality tests override them.
"""
import pytest

from egress import guards
from egress.errors import (
    E_NO_REPORT,
    E_NO_ROUTE,
    E_NOT_ROOT,
    E_OBSERVE_WINDOW,
    E_SELECT_EMPTY,
)
from egress.state import STATES, Machine


# --- Fix 3 [06]: INIT runtime guard (SPEC §5) ---------------------------------
def test_runtime_guard_requires_root():
    with pytest.raises(E_NOT_ROOT):
        guards.ensure_runtime(is_root=False, iface="eth0", has_route=True)
    with pytest.raises(E_NOT_ROOT):
        Machine(is_root=False)


def test_runtime_guard_requires_route_and_iface():
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, iface="eth0", has_route=False)
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, iface="", has_route=True)
    with pytest.raises(E_NO_ROUTE):
        Machine(has_route=False)


def test_runtime_guard_happy_path():
    guards.ensure_runtime(is_root=True, iface="eth0", has_route=True)
    m = Machine(is_root=True, iface="eth0", has_route=True)
    assert m.state == "INIT"


# reality resolution (resolvers overridden per test, over the conftest stub)
def test_runtime_resolves_root_from_os(monkeypatch):
    monkeypatch.setattr(guards, "_real_root", lambda: False)
    with pytest.raises(E_NOT_ROOT):
        guards.ensure_runtime()  # is_root None -> resolved False


def test_runtime_resolves_iface(monkeypatch):
    monkeypatch.setattr(guards, "_real_iface", lambda: None)
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, has_route=True)  # iface None -> None


def test_runtime_resolves_route(monkeypatch):
    monkeypatch.setattr(guards, "_real_default_route", lambda: False)
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, iface="eth0")  # has_route None -> False


def test_runtime_reality_happy_path():
    guards.ensure_runtime()  # conftest stub: root/eth0/route all healthy
    assert Machine().state == "INIT"


# loopback-only host => E_NO_ROUTE, and the message names the iface
def test_loopback_only_is_rejected(monkeypatch):
    monkeypatch.setattr(guards, "_real_iface", lambda: None)  # only "lo" -> None
    with pytest.raises(E_NO_ROUTE) as exc:
        guards.ensure_runtime(is_root=True, has_route=True)
    assert "iface" in str(exc.value)


def test_no_route_message_names_iface_or_route():
    with pytest.raises(E_NO_ROUTE) as exc:
        guards.ensure_runtime(is_root=True, iface="eth0", has_route=False)
    assert "iface" in str(exc.value) or "route" in str(exc.value)


# _iface_from_parsed unit: a loopback-only resolution yields None
def test_iface_from_parsed_skips_lo():
    assert guards._iface_from_parsed("eth0", ["lo", "eth0"]) == "eth0"
    assert guards._iface_from_parsed("lo", ["lo"]) is None
    assert guards._iface_from_parsed(None, ["lo", "eth1"]) == "eth1"
    assert guards._iface_from_parsed(None, ["lo"]) is None
    assert guards._iface_from_parsed(None, []) is None


# --- SPEC §6 state guards -----------------------------------------------------
def test_probe_before_observe_window_raises():
    m = Machine(confirm=True)
    with pytest.raises(E_OBSERVE_WINDOW):
        m.enter_probe()


def test_probe_after_observe_window_ok():
    m = Machine(confirm=True, budget=10)
    m.observe_host()
    res = m.enter_probe()
    assert res["state"] == "PROBE"
    assert res["probed"] is True


def test_select_empty_without_force_raises():
    m = Machine()
    with pytest.raises(E_SELECT_EMPTY):
        m.select([])


def test_select_empty_with_force_ok():
    m = Machine(force=True)
    assert m.select([]) == "SELECT"


def test_select_with_viable_ok():
    m = Machine()
    assert m.select(["a1"]) == "SELECT"


def test_exit_without_report_raises():
    m = Machine()
    with pytest.raises(E_NO_REPORT):
        m.exit()


def test_exit_with_report_ok():
    m = Machine()
    m.set_report({"main": [], "candidates": []})
    assert m.exit() == "EXIT"
    assert m.closed is True


def test_budget_zero_jumps_to_select_not_abort():
    m = Machine(confirm=True, budget=0)
    m.observe_host()
    res = m.enter_probe([{"id": "p1", "affects": ["H-1"]}])
    assert res["state"] == "SELECT"
    assert res["probed"] is False
    assert m.closed is False


def test_action_without_affects_is_not_scheduled():
    actions = [
        {"id": "p1", "affects": ["H-1"]},
        {"id": "p2"},
        {"id": "p3", "affects": []},
        {"id": "p4", "affects": ["H-2", "H-3"]},
    ]
    scheduled = guards.schedule_probes(actions)
    assert [a["id"] for a in scheduled] == ["p1", "p4"]


def test_machine_does_not_schedule_affectless_probe():
    m = Machine(confirm=True, budget=10)
    m.observe_host()
    res = m.enter_probe([{"id": "p1", "affects": ["H-1"]}, {"id": "p2"}])
    assert [a["id"] for a in res["scheduled"]] == ["p1"]


def test_clock_is_injectable():
    ticks = iter([10.0, 11.0, 12.0, 13.0])
    m = Machine(confirm=True, budget=10, clock=lambda: next(ticks))
    m.observe_host()
    m.enter_probe()
    m.set_report({"x": 1})
    m.exit()
    stamps = [t for _, t in m.timeline]
    assert stamps == [10.0, 11.0, 12.0]


def test_no_sleep_in_state_or_guards_source():
    import inspect

    import egress.guards as g
    import egress.state as s
    for mod in (g, s):
        assert "time.sleep" not in inspect.getsource(mod)


# --- Fix 6 [06]: panic from snapshot ------------------------------------------
# A new mutable attribute outside this set trips the guardian test and must be named.
EXPECTED_MACHINE_ATTRS = {
    "clock", "confirm", "force", "budget", "spent", "admitted", "syn", "all_ports", "open_ports", "packets", "state", "report", "iface",
    "_snapshot", "closed", "observe_window", "panicked", "timeline", "requests_passive",
    "requests_directed", "hosts",
}
# Operational keys compared against the snapshot after panic (panicked/closed are
# intentionally True; timeline is append-only).
_SNAPSHOT_COMPARE = {"confirm", "force", "budget", "state", "report", "observe_window"}


def test_machine_attribute_set_is_known():
    actual = set(Machine().__dict__)
    intruders = actual - EXPECTED_MACHINE_ATTRS
    missing = EXPECTED_MACHINE_ATTRS - actual
    assert not intruders, f"unexpected attribute(s): {intruders}"
    assert not missing, f"missing attribute(s): {missing}"


@pytest.mark.parametrize("state", STATES)
def test_panic_from_every_state_matches_snapshot(state):
    m = Machine(confirm=True, force=True, budget=7)
    snap = {k: m._snapshot[k] for k in _SNAPSHOT_COMPARE}
    m.state = state
    m.observe_window = True
    m.set_report({"x": 1})
    m.confirm = False
    m.force = False
    m.budget = 0
    m.panic()
    for key in _SNAPSHOT_COMPARE:
        assert getattr(m, key) == snap[key], key
    assert m.panicked is True
    assert m.closed is True
    assert m.timeline[-1][:2] == ("PANIC", state)  # origin recorded


def test_panic_is_idempotent():
    m = Machine(clock=lambda: 1.0)
    m.state = "PROBE"
    m.panic()
    m.panic()
    panic_entries = [e for e in m.timeline if e[0] == "PANIC"]
    assert len(panic_entries) == 1  # no duplicate
    assert m.closed is True


def test_panic_timeline_is_append_only():
    m = Machine()
    m.observe_host()
    before = list(m.timeline)
    m.panic()
    assert m.timeline[: len(before)] == before  # nothing removed/rewritten
    assert m.timeline[-1][0] == "PANIC"


def test_select_empty_detail_reaches_the_message():
    with pytest.raises(E_SELECT_EMPTY) as raised:
        guards.ensure_select_viable([], False, " (0 pages, 3 fetch failures)")
    assert "3 fetch failures" in str(raised.value)


def test_panic_keeps_the_traffic_that_already_left():
    m = Machine()
    m.spent = 3
    m.admitted = 3
    m.packets = 3
    m.requests_passive = 5
    m.hosts = {"a.example"}
    m.panic()
    assert (m.spent, m.admitted, m.packets, m.requests_passive) == (3, 3, 3, 5)
    assert m.hosts == {"a.example"}
    assert m.panicked is True
