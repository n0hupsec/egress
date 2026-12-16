"""Ticket 11 - gamble set per profile."""
from egress.plan.gambles import gambles


def test_onprem_has_five_gambles():
    assert len(gambles("onprem_ngfw")) == 5


def test_cloud_has_none():
    assert gambles("cloud") == ()


def test_gambles_are_the_five_known_paths():
    assert [gamble.path for gamble in gambles("onprem_ngfw")] == [
        "/.git/HEAD",
        "/.env",
        "/backup.zip",
        "/actuator/env",
        "/v2/api-docs",
    ]


def test_gambles_do_not_count_against_ports():
    assert all(not gamble.counts_against_ports for gamble in gambles("onprem_ngfw"))


def test_gambles_are_high_interest_and_low_blast():
    assert all(
        gamble.interest == "high" and gamble.blast_radius == "low"
        for gamble in gambles("onprem_ngfw")
    )
