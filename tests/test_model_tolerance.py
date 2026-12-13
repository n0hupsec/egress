"""Model inputs from a transport must not crash the run (SPEC 16, 18, 19)."""
from egress.model.interest import compute_interest
from egress.model.observation import Observation
from egress.model.veracity import compute_veracity


def _obs(weight="supporting"):
    return Observation("o", "port_state", weight, True, False, "s", "weak", "observed", None)


def test_an_unknown_weight_counts_as_supporting():
    result = compute_veracity([_obs("fuerte")])
    assert result.score == 1
    assert result.grade == "V1"


def test_non_numeric_interest_inputs_do_not_raise():
    assert compute_interest({"base": 10, "name_hints": "many", "intel": "high"}) == 10
