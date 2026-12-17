"""Header: the nineteen fields, the warnings and the forensic band."""
import re

import pytest

from egress.report.header import FIELDS, SCHEMA, build_header, forensic

STAMP = 1_700_000_000.0
ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHORT_MAIN = "main list thin, review candidates"
LOW_CONFIDENCE = "low-confidence run"
EXPECTED_FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "spent",
    "forensic",
    "blocked",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version",
    "schema",
    "exposure",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)


class Machine:
    def __init__(self, packets=10, budget=100, directed=0, ports=0, spent=0, blocked=False):
        self.profile = "closed"
        self.packets = packets
        self.budget = budget
        self.requests_directed = directed
        self.port_packets = ports
        self.spent = spent
        self.blocked = blocked

    def clock(self):
        return STAMP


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
        exposure="edge",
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


def test_packets_come_from_machine():
    assert header(machine=Machine(packets=77))["packets"] == 77


def test_forensic_counts_only_the_directed_phase():
    assert header(machine=Machine(packets=99, directed=0))["forensic"] == "none"
    assert header(machine=Machine(packets=99, directed=99, budget=100))["forensic"] == "<100%"


def test_forensic_adds_the_port_sweep():
    machine = Machine(directed=4, budget=100)
    without = header(machine=machine)["forensic"]
    machine.port_packets = 36
    with_ports = header(machine=machine)["forensic"]
    assert without == "<5%"
    assert with_ports == "<50%"


def test_exposure_comes_from_the_verdict():
    assert header()["exposure"] == "edge"
    assert header(exposure="origin")["exposure"] == "origin"


def test_exposure_reads_a_result_object():
    from types import SimpleNamespace

    assert header(exposure=SimpleNamespace(verdict="origin"))["exposure"] == "origin"


def test_exposure_falls_back_to_unknown():
    assert header(exposure=None)["exposure"] == "unknown"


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


def test_the_twentyone_fields_are_exactly_these_in_order():
    assert FIELDS == EXPECTED_FIELDS


def test_the_budget_and_the_spent_packets_are_published():
    out = header(machine=Machine(budget=30, spent=4))
    assert out["budget"] == 30
    assert out["spent"] == 4


def test_spent_comes_from_the_machine():
    assert header(machine=Machine(spent=7))["spent"] == 7


def test_blocked_is_empty_by_default():
    assert not header()["blocked"]


def test_blocked_is_yes_when_the_target_blocked():
    assert header(machine=Machine(blocked=True))["blocked"] == "yes"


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
    h = header(main=["a", "b", "c"], candidates=[cand() for _ in range(8)])
    assert len(h["warnings"]) == 1 and h["warnings"][0].startswith(LOW_CONFIDENCE)


def test_no_warnings_with_main_three_and_total_ten():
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
    assert forensic(1, 30) == "<5%"
    assert forensic(2, 30) == "<10%"
    assert forensic(3, 30) == "<25%"
    assert forensic(3, 6) == "<75%"
    assert forensic(0, 0) == "none"


def test_forensic_never_exceeds_one_hundred_percent():
    assert forensic(40, 30) == "100%"


def test_low_confidence_warning_carries_the_numbers_and_the_cause():
    main = [cand()]
    candidates = [cand(main=False) for _ in range(5)]
    data = build_header(
        Machine(packets=0), "t", "10.0.0.1", "edge", Honeypot(), None,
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
        Machine(packets=4), "t", "10.0.0.1", "edge", Honeypot(), None,
        main=main, candidates=candidates,
    )
    assert "no direct observation" in data["warnings"][1]


def test_the_footprint_counts_requests_and_hosts():
    from types import SimpleNamespace

    machine = SimpleNamespace(
        clock=lambda: 0.0, profile="onprem_ngfw", requests_passive=4,
        requests_directed=3, hosts={"a.example", "b.example"},
    )
    data = build_header(
        machine, "https://dmz.example", "203.0.113.9", "edge", "low", None,
        main=[], candidates=[],
    )
    assert data["requests_passive"] == 4
    assert data["requests_directed"] == 3
    assert data["hosts_contacted"] == 2
    assert data["footprint"] == "4 passive, 3 directed, 2 hosts"


def test_one_host_is_singular():
    from types import SimpleNamespace

    machine = SimpleNamespace(
        clock=lambda: 0.0, requests_passive=1, requests_directed=0, hosts={"a.example"}
    )
    data = build_header(
        machine, "https://dmz.example", "203.0.113.9", "edge", "low", None,
        main=[], candidates=[],
    )
    assert data["footprint"] == "1 passive, 0 directed, 1 host"

def test_the_build_and_the_schema_are_published():
    data = header()
    assert isinstance(data["version"], str) and data["version"]
    assert data["schema"] == SCHEMA


def test_the_schema_names_the_report_format_and_the_spec_version():
    assert SCHEMA == "egress-report/3.14"


def test_a_dirty_tree_is_marked_in_the_version(monkeypatch):
    import egress.report.header as header_module

    monkeypatch.setattr(
        header_module, "_git", lambda args: "abc1234" if args[0] == "rev-parse" else " M x"
    )
    assert header_module._version() == "abc1234-dirty"


def test_a_clean_tree_is_not_marked(monkeypatch):
    import egress.report.header as header_module

    monkeypatch.setattr(
        header_module, "_git", lambda args: "abc1234" if args[0] == "rev-parse" else ""
    )
    assert header_module._version() == "abc1234"


def test_without_a_repository_the_installed_build_is_used(monkeypatch):
    import importlib.metadata

    import egress.report.header as header_module

    def no_git(args):
        raise OSError("no git")

    monkeypatch.setattr(header_module, "_git", no_git)
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "9.9.9")
    assert header_module._version() == "9.9.9"


def test_unknown_when_neither_the_tree_nor_the_install_exists(monkeypatch):
    import importlib.metadata

    import egress.report.header as header_module

    def no_git(args):
        raise OSError("no git")

    def no_install(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(header_module, "_git", no_git)
    monkeypatch.setattr(importlib.metadata, "version", no_install)
    assert header_module._version() == "unknown"


def test_the_header_carries_the_budget_the_band_is_measured_against():
    out = header(machine=Machine(directed=3, budget=6))
    assert out["budget"] == 6
    assert out["forensic"] == "<75%"
