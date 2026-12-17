"""F3.6: spent and blocked are published in the header."""
from egress.report.header import FIELDS, build_header

STAMP = 1_700_000_000.0


class Machine:
    def __init__(self, spent=0, blocked=False):
        self.profile = "onprem_ngfw"
        self.packets = 10
        self.budget = 30
        self.spent = spent
        self.blocked = blocked
        self.requests_directed = 0
        self.port_packets = 0

    def clock(self):
        return STAMP


def _header(**over):
    kwargs = dict(
        machine=Machine(),
        target="https://dmz.example/",
        ip="203.0.113.9",
        exposure="edge",
        honeypot="low",
        engagement=None,
        main=[],
        candidates=[],
    )
    kwargs.update(over)
    return build_header(**kwargs)


def test_spent_and_blocked_are_in_the_field_list():
    assert "spent" in FIELDS
    assert "blocked" in FIELDS


def test_the_field_list_has_twentyone_entries():
    assert len(FIELDS) == 21


def test_spent_comes_from_the_machine():
    assert _header(machine=Machine(spent=7))["spent"] == 7


def test_blocked_is_empty_by_default():
    assert not _header()["blocked"]


def test_blocked_is_yes_when_the_target_blocked():
    assert _header(machine=Machine(blocked=True))["blocked"] == "yes"
