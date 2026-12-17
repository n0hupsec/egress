"""F6.2: _green_eligible reads the honeypot level from one source only."""
from egress.report.render import _green_eligible


def _item(**over):
    item = {
        "has_direct_observation": True,
        "signal": "preauth",
        "interest": 80,
        "interest_inputs": {"honeypot": "low"},
    }
    item.update(over)
    return item


def test_high_honeypot_in_interest_inputs_blocks_green():
    assert _green_eligible(_item(interest_inputs={"honeypot": "high"})) is False


def test_low_honeypot_in_interest_inputs_allows_green():
    assert _green_eligible(_item(interest_inputs={"honeypot": "low"})) is True


def test_item_honeypot_is_ignored_when_it_disagrees():
    item = _item(honeypot="high", interest_inputs={"honeypot": "low"})
    assert _green_eligible(item) is True


def test_item_honeypot_low_does_not_override_interest_inputs_high():
    item = _item(honeypot="low", interest_inputs={"honeypot": "high"})
    assert _green_eligible(item) is False


def test_missing_interest_inputs_is_not_high():
    item = _item()
    del item["interest_inputs"]
    assert _green_eligible(item) is True
