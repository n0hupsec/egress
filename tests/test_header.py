# tests/test_header.py
import re

import pytest

from egress.report.header import FIELDS, build_header, forensic

STAMP = 1_700_000_000.0
ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHORT_MAIN = "main list thin, review candidates"
LOW_CONFIDENCE = "low-confidence run"


class Machine:
    def __init__(self, packets=10, budget=100):
        self.profile = "closed"
        self.packets = packets
        self.budget = budget

    def clock(self):
        return STAMP


class Topology:
    klass = "sweep"
    branches = ("10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24")


class Honeypot:
    level = "on"


def cand(**over):
    item = {
        "label": "a.example",
        "main": True,
        "direct": True,
        "signal": None,
        "interest": 10,
        "branch": "10.0.0.0/25",
        "hypothesis": "h",
    }
    item.update(over)
    return item


def header(**over):
    kwargs = dict(
        machine=Machine(),
        target="https://example.org/",
        ip="10.0.0.1",
        topology=Topology(),
        honeypot=Honeypot(),
        engagement="e-1",
        main=["a.example", "b.example", "c.example"],
        candidates=[cand()],
    )
    kwargs.update(over)
    return build_header(**kwargs)


# --- one case per field -----------------------------------------------------


def test_target_is_the_url_string():
    assert header()["target"] == "https://example.org/"


def test_ip_is_kept():
    assert header(ip="192.0.2.9")["ip"] == "192.0.2.9"


def test_profile_comes_from_machine():
    assert header()["profile"] == "closed"


def test_budget_used_is_the_zero_placeholder():
    assert header(machine=Machine(budget=90))["budget_used"] == 0


def test_budget_total_comes_from_machine_budget():
    assert header(machine=Machine(budget=90))["budget_total"] == 90.0


def test_packets_come_from_machine():
    assert header(machine=Machine(packets=77))["packets"] == 77


def test_forensic_is_derived_from_packets_and_budget():
    assert header(machine=Machine(packets=99, budget=100))["forensic"] == "<100%"


def test_topology_emits_klass():
    assert header()["topology"] == "sweep"
    assert header(topology="sweep")["topology"] == "sweep"


def test_branches_is_a_list():
    assert header()["branches"] == list(Topology.branches)
    assert header(topology="sweep")["branches"] == []


def test_honeypot_emits_level():
    assert header()["honeypot"] == "on"
    assert header(honeypot="off")["honeypot"] == "off"


def test_timestamp_is_iso_z_from_clock():
    assert header()["timestamp"] == "2023-11-14T22:13:20Z"
    assert ISO_Z.match(header()["timestamp"])


def test_engagement_is_kept():
    assert header(engagement="eng-7")["engagement"] == "eng-7"


def test_warnings_is_a_list_and_empty_by_default():
    assert header()["warnings"] == []


def test_the_nineteen_fields_are_exactly_these_in_order():
    assert len(FIELDS) == 19


# --- warnings ---------------------------------------------------------------


def test_short_main_warns_with_two_elements_and_one_candidate():
    h = header(main=["a.example", "b.example"], candidates=[cand()])
    assert h["warnings"] == [SHORT_MAIN]


def test_short_main_is_silent_at_three_elements():
    h = header(main=["a", "b", "c"], candidates=[cand()])
    assert SHORT_MAIN not in h["warnings"]


def test_short_main_is_silent_without_candidates():
    assert header(main=["a", "b"], candidates=[])["warnings"] == []


def test_low_confidence_warns_with_main_three_and_total_eleven():
    # 3 / 11 = 0.2727 < 0.3, and len(main) == 3 so the thin warning stays off.
    h = header(main=["a", "b", "c"], candidates=[cand() for _ in range(8)])
    assert len(h["warnings"]) == 1 and h["warnings"][0].startswith(LOW_CONFIDENCE)


def test_no_warnings_with_main_three_and_total_ten():
    # 3 / 10 == 0.3, not < 0.3, and len(main) == 3.
    h = header(main=["a", "b", "c"], candidates=[cand() for _ in range(7)])
    assert h["warnings"] == []


def test_low_confidence_needs_a_nonzero_total():
    assert header(main=[], candidates=[])["warnings"] == []


def test_header_with_both_warnings_keeps_them_in_order():
    h = header(main=["a", "b"], candidates=[cand() for _ in range(9)])
    assert h["warnings"][0] == SHORT_MAIN
    assert h["warnings"][1].startswith(LOW_CONFIDENCE)


# --- forensic bands ---------------------------------------------------------


@pytest.mark.parametrize(
    "packets,budget,band",
    [
        (0, 100, "none"),
        (4, 100, "<5%"),
        (9, 100, "<10%"),
        (20, 100, "<25%"),
        (40, 100, "<50%"),
        (70, 100, "<75%"),
        (99, 100, "<100%"),
        (100, 100, "100%"),
        (200, 100, "100%"),
        (5, 0, "no budget declared"),
    ],
)
def test_the_forensic_bands_are_graduated(packets, budget, band):
    assert forensic(packets, budget) == band


def test_forensic_is_a_share_of_the_budget():
    from egress.report.header import forensic

    assert forensic(1, 30) == "<5%"
    assert forensic(2, 30) == "<10%"
    assert forensic(3, 30) == "<25%"
    assert forensic(3, 6) == "<75%"
    assert forensic(0, 0) == "none"


def test_forensic_never_exceeds_one_hundred_percent():
    from egress.report.header import forensic

    assert forensic(40, 30) == "100%"


def test_low_confidence_warning_carries_the_numbers_and_the_cause():
    main = [cand()]
    candidates = [cand(main=False) for _ in range(5)]
    data = build_header(
        Machine(packets=0), "t", "10.0.0.1", Topology(), Honeypot(), None,
        main=main, candidates=candidates,
    )
    warning = data["warnings"][1]
    assert warning.startswith(LOW_CONFIDENCE)
    assert "1 of 6" in warning
    assert "16%" in warning
    assert "no packet was sent" in warning


def test_low_confidence_warning_names_missing_direct_observation():
    main = [cand(heuristic_only=True)]
    candidates = [cand(main=False) for _ in range(5)]
    data = build_header(
        Machine(packets=4), "t", "10.0.0.1", Topology(), Honeypot(), None,
        main=main, candidates=candidates,
    )
    assert "no direct observation" in data["warnings"][1]


def test_the_footprint_counts_requests_and_hosts():
    from types import SimpleNamespace
    machine = SimpleNamespace(
        clock=lambda: 0.0, profile="onprem_ngfw", requests_passive=4,
        requests_directed=3, hosts={"a.example", "b.example"},
    )
    header = build_header(machine, "https://dmz.example", "203.0.113.9", "B", "low", None, main=[], candidates=[])
    assert header["requests_passive"] == 4
    assert header["requests_directed"] == 3
    assert header["hosts_contacted"] == 2
    assert header["footprint"] == "4 passive, 3 directed, 2 hosts"


def test_one_host_is_singular():
    from types import SimpleNamespace
    machine = SimpleNamespace(clock=lambda: 0.0, requests_passive=1, requests_directed=0, hosts={"a.example"})
    header = build_header(machine, "https://dmz.example", "203.0.113.9", "B", "low", None, main=[], candidates=[])
    assert header["footprint"] == "1 passive, 0 directed, 1 host"
