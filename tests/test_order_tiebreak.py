"""Equal interest is broken by the path, not by the id (SPEC 20)."""
from egress.plan.order import order_hypotheses


def test_equal_interest_puts_the_shorter_path_first():
    rows = [
        {"id": "b", "veracity": "V1", "interest": 60, "url": "http://h/api/a/b/c"},
        {"id": "a", "veracity": "V1", "interest": 60, "url": "http://h/x"},
    ]
    assert [row["id"] for row in order_hypotheses(rows)] == ["a", "b"]


def test_equal_length_falls_back_to_the_value():
    rows = [
        {"id": "z", "veracity": "V1", "interest": 60, "url": "http://h/zz"},
        {"id": "a", "veracity": "V1", "interest": 60, "url": "http://h/aa"},
    ]
    assert [row["id"] for row in order_hypotheses(rows)] == ["a", "z"]

