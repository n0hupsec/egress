"""Pacing is a window, never a fixed interval."""
from egress.cli import _jitter
from egress.collect import pace


def test_a_number_means_zero_to_that():
    assert _jitter("3") == (0.0, 3.0)
    assert _jitter("0.75") == (0.0, 0.75)


def test_a_pair_is_an_explicit_window():
    assert _jitter("0-3") == (0.0, 3.0)
    assert _jitter("2-5") == (2.0, 5.0)


def test_zero_turns_pacing_off():
    assert _jitter("0") == (0.0, 0.0)


def test_wait_lands_inside_the_window():
    slept = []
    for _ in range(30):
        pace.wait((0.5, 3.0), sleep=slept.append)
    assert len(slept) == 30
    assert all(0.5 <= value <= 3.0 for value in slept)
    assert len(set(slept)) > 1


def test_wait_accepts_a_bare_number():
    slept = []
    pace.wait(2, sleep=slept.append)
    assert len(slept) == 1
    assert 0.0 <= slept[0] <= 2.0


def test_wait_never_sleeps_on_zero_or_garbage():
    slept = []
    for window in (0, (0.0, 0.0), "nope", None, (1.0, 1.0)):
        pace.wait(window, sleep=slept.append)
    assert slept == []
