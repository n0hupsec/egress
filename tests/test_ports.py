"""Ticket 11 - port lists per role, class order and open-port promotion."""
import pathlib

import pytest

from egress.plan import ports

DATA = pathlib.Path(__file__).resolve().parents[1] / "egress" / "data" / "ports_by_role.yaml"


def test_each_role_returns_exactly_its_file_list():
    roles = ports.load_roles(DATA)
    for role, expected in roles.items():
        assert ports.load_role(DATA, role) == expected


def test_unknown_role_returns_six_of_its_own_list():
    values = ports.load_role(DATA, "unknown")
    assert len(values) == 6
    assert set(values) == set(ports.load_roles(DATA)["unknown"])


def test_open_port_goes_first_with_zero_cost():
    plan = ports.build(DATA, "web", open_ports=(8080,))
    assert plan.entries[0].port == 8080
    assert plan.entries[0].cost == 0
    assert all(entry.cost == 1 for entry in plan.entries[1:])


def test_udp_is_dropped_without_confirm():
    plan = ports.build(DATA, "mgmt")
    assert all(entry.klass != "udp" for entry in plan.entries)


def test_udp_is_last_with_confirm():
    plan = ports.build(DATA, "mgmt", confirm=True)
    assert plan.entries[-1].klass == "udp"


def test_gate_before_service_before_web():
    assert [entry.klass for entry in ports.order([443, 6379, 22])] == [
        "gate",
        "filter",
        "web",
    ]


def test_udp_ports_are_udp():
    assert all(entry.proto == "udp" for entry in ports.order([623, 161]))


def test_syn_method_is_marked():
    assert ports.build(DATA, "web").method == "connect"
    assert ports.build(DATA, "web", syn=True).method == "syn"


def test_unknown_role_falls_back_to_unknown():
    assert len(ports.load_role(DATA, "nope")) == ports.UNKNOWN_COUNT


def test_all_ports_lifts_the_unknown_cap():
    full = ports.load_roles(DATA)["unknown"]
    capped = ports.load_role(DATA, "nope")
    lifted = ports.load_role(DATA, "nope", all_ports=True)
    assert lifted == full
    assert len(capped) == min(len(full), ports.UNKNOWN_COUNT)

def test_the_vpn_udp_ports_are_udp_class():
    assert [entry.klass for entry in ports.order([1194, 500, 4500])] == ["udp"] * 3


def test_the_vpn_udp_ports_are_dropped_without_confirm():
    assert all(entry.proto != "udp" for entry in ports.build(DATA, "vpn").entries)


def test_the_curated_file_order_decides_inside_a_class():
    assert [entry.port for entry in ports.build(DATA, "web").entries] == [
        443, 80, 8443, 8080, 8000
    ]
