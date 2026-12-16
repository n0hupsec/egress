"""Gamble set: cheap bets kept outside the port budget (SPEC §14; ticket 11)."""
from dataclasses import dataclass

GAMBLE_BUDGET = {"onprem_ngfw": 5, "cloud": 0}


@dataclass(frozen=True)
class Gamble:
    path: str
    kind: str
    interest: str = "high"
    blast_radius: str = "low"
    counts_against_ports: bool = False


GAMBLES = (
    Gamble("/.git/HEAD", "git"),
    Gamble("/.env", "env"),
    Gamble("/backup.zip", "backup"),
    Gamble("/actuator/env", "actuator"),
    Gamble("/v2/api-docs", "apidocs"),
)


def gambles(profile):
    return GAMBLES[: GAMBLE_BUDGET.get(profile, 0)]
