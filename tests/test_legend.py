"""The legend explains the one code that can mean four things."""
from egress.report.render import COMMAND_HELP


def test_legend_explains_the_no_response_code():
    text = COMMAND_HELP if isinstance(COMMAND_HELP, str) else " ".join(COMMAND_HELP)
    assert "000" in text
    assert "-sS" in text
