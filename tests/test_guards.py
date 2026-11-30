"""Ticket 06 — states and guards (SPEC §6, §4). Run: python -m pytest

CONFORMANCE: a PROBE action without `affects` is not scheduled.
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


# Fix 3 [06]: INIT runtime guard (SPEC §5)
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


# Fix 3 [06]: reality detection when parameters are None
def test_runtime_resolves_root_from_os(monkeypatch):
    monkeypatch.setattr(guards, "_real_root", lambda: False)
    with pytest.raises(E_NOT_ROOT):
        guards.ensure_runtime(iface="eth0", has_route=True)  # is_root None -> resolved


def test_runtime_resolves_iface_from_socket(monkeypatch):
    monkeypatch.setattr(guards, "_real_root", lambda: True)
    monkeypatch.setattr(guards.socket, "if_nameindex", lambda: [])
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, has_route=True)  # iface None -> resolved empty


def test_runtime_resolves_route(monkeypatch):
    monkeypatch.setattr(guards, "_real_default_route", lambda: False)
    with pytest.raises(E_NO_ROUTE):
        guards.ensure_runtime(is_root=True, iface="eth0")  # has_route None -> resolved False


def test_runtime_reality_happy_path(monkeypatch):
    monkeypatch.setattr(guards, "_real_root", lambda: True)
    monkeypatch.setattr(guards.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    monkeypatch.setattr(guards, "_real_default_route", lambda: True)
    guards.ensure_runtime()  # all resolved from reality, no raise


# AC: PROBE antes de la guarda => E_OBSERVE_WINDOW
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


# AC: SELECT sin viables y sin --force => E_SELECT_EMPTY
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


# AC: EXIT sin informe => E_NO_REPORT
def test_exit_without_report_raises():
    m = Machine()
    with pytest.raises(E_NO_REPORT):
        m.exit()


def test_exit_with_report_ok():
    m = Machine()
    m.set_report({"main": [], "candidates": []})
    assert m.exit() == "EXIT"
    assert m.closed is True


# AC: panic desde cada estado revierte
# Fix 4 [06]: panic also resets budget, confirm and force to their initial values
@pytest.mark.parametrize("state", STATES)
def test_panic_from_every_state_reverts_and_closes(state):
    m = Machine(confirm=True, force=True, budget=7)
    m.state = state
    m.observe_window = True
    m.set_report({"x": 1})
    # mutate the runtime toggles away from their initial values
    m.confirm = False
    m.force = False
    m.budget = 0
    m.panic()
    assert m.panicked is True
    assert m.closed is True
    assert m.state == "INIT"
    assert m.observe_window is False
    assert m.report is None
    assert m.confirm is True   # reset to initial
    assert m.force is True     # reset to initial
    assert m.budget == 7       # reset to initial


# AC: presupuesto 0 en PROBE salta a SELECT, no aborta
def test_budget_zero_jumps_to_select_not_abort():
    m = Machine(confirm=True, budget=0)
    m.observe_host()
    res = m.enter_probe([{"id": "p1", "affects": ["H-1"]}])
    assert res["state"] == "SELECT"
    assert res["probed"] is False
    assert m.closed is False  # not an abort


# AC / CONFORMANCE: acción sin affects no se planifica
def test_action_without_affects_is_not_scheduled():
    actions = [
        {"id": "p1", "affects": ["H-1"]},
        {"id": "p2"},                 # no affects key
        {"id": "p3", "affects": []},  # empty affects
        {"id": "p4", "affects": ["H-2", "H-3"]},
    ]
    scheduled = guards.schedule_probes(actions)
    assert [a["id"] for a in scheduled] == ["p1", "p4"]


def test_machine_does_not_schedule_affectless_probe():
    m = Machine(confirm=True, budget=10)
    m.observe_host()
    res = m.enter_probe([{"id": "p1", "affects": ["H-1"]}, {"id": "p2"}])
    assert [a["id"] for a in res["scheduled"]] == ["p1"]


# AC: reloj inyectable, sin dormir en tests
def test_clock_is_injectable():
    ticks = iter([10.0, 11.0, 12.0, 13.0])
    m = Machine(confirm=True, budget=10, clock=lambda: next(ticks))
    m.observe_host()           # tick 10
    m.enter_probe()            # tick 11
    m.set_report({"x": 1})
    m.exit()                   # tick 12
    stamps = [t for _, t in m.timeline]
    assert stamps == [10.0, 11.0, 12.0]


def test_no_sleep_in_state_or_guards_source():
    import egress.guards as g
    import egress.state as s
    import inspect
    for mod in (g, s):
        assert "time.sleep" not in inspect.getsource(mod)
