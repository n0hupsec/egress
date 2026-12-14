"""Ticket 04 — topology classification (SPEC §11). Run: python -m pytest

Contract:
  egress.infer.topology.classify_topology(a_signals, b_signals, *, contradiction=False)
      -> Topology
  Topology: .klass in {"A","B","unknown"}, .branches (tuple)
  unknown emits both deliverables as two separate branches ("A","B").
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from egress.infer.topology import classify_topology
from egress.infer import topology_signals

FIX = Path(__file__).parent / "fixtures"
CASES = json.loads((FIX / "topo_cases.json").read_text(encoding="utf-8"))["cases"]


# AC: 1 A signal => A; 5 B and 0 A => B; 2 B => unknown; never B below 4;
#     a later contradiction drops it to unknown
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_topology_classification(case):
    t = classify_topology(
        case["a_signals"], case["b_signals"], contradiction=case["contradiction"]
    )
    assert t.klass == case["expected_class"]


# AC: never B below 4 signals
@pytest.mark.parametrize("n", [0, 1, 2, 3])
def test_never_B_below_four_signals(n):
    t = classify_topology([], ["b"] * n)
    assert t.klass != "B"


def test_four_B_is_B_boundary():
    assert classify_topology([], ["b"] * 4).klass == "B"


# AC: unknown emits two separate branches, never mixed
def test_unknown_emits_two_separate_branches():
    t = classify_topology([], ["b", "b"])
    assert t.klass == "unknown"
    assert t.branches == ("A", "B")
    assert len(set(t.branches)) == 2


def test_decided_class_emits_single_branch():
    assert classify_topology(["a"], []).branches == ("A",)
    assert classify_topology([], ["b"] * 4).branches == ("B",)


# AC: a later contradiction drops it to unknown (and then emits both branches)
def test_contradiction_drops_to_unknown_and_splits():
    t = classify_topology(["a"], ["b"] * 5, contradiction=True)
    assert t.klass == "unknown"
    assert t.branches == ("A", "B")


class _Batch:
    """Only .value(name) is read, so this is enough."""

    def __init__(self, **values):
        self._values = values

    def value(self, name):
        return self._values.get(name)


def _route(destination, mask, iface="eth0"):
    return SimpleNamespace(destination=destination, mask=mask, iface=iface)


def test_a_private_route_is_an_a_signal():
    batch = _Batch(routes=(_route("10.20.0.0", "255.255.0.0"),))
    assert topology_signals.a_signals(batch) == ["rfc1918_route:10.20.0.0/16"]


def test_a_default_route_alone_is_not_an_a_signal():
    assert topology_signals.a_signals(_Batch(routes=(_route("0.0.0.0", "0.0.0.0"),))) == []


def test_loopback_is_not_an_a_signal():
    batch = _Batch(routes=(_route("127.0.0.0", "255.0.0.0", iface="lo"),))
    assert topology_signals.a_signals(batch) == []


def test_a_second_private_interface_is_an_a_signal():
    batch = _Batch(routes=(
        _route("10.1.0.0", "255.255.0.0", iface="eth1"),
        _route("10.2.0.0", "255.255.0.0", iface="eth2"),
    ))
    signals = topology_signals.a_signals(batch)
    assert any(signal.startswith("second_interface") for signal in signals)


def test_the_same_network_counts_once():
    batch = _Batch(routes=(_route("10.1.0.0", "255.255.0.0"), _route("10.1.0.0", "255.255.0.0")))
    assert len(topology_signals.a_signals(batch)) == 1


def test_a_connected_route_is_not_a_signal():
    from types import SimpleNamespace

    from egress.infer.topology_signals import a_signals

    route = SimpleNamespace(iface="eth0", destination="192.168.1.0",
                            mask="255.255.255.0", gateway="0.0.0.0")
    batch = SimpleNamespace(value=lambda name: (route,) if name == "routes" else ())
    assert a_signals(batch) == []


def test_the_same_route_behind_a_gateway_is_a_signal():
    from types import SimpleNamespace

    from egress.infer.topology_signals import a_signals

    route = SimpleNamespace(iface="eth0", destination="192.168.1.0",
                            mask="255.255.255.0", gateway="192.168.1.1")
    batch = SimpleNamespace(value=lambda name: (route,) if name == "routes" else ())
    assert a_signals(batch) == ["rfc1918_route:192.168.1.0/24"]
