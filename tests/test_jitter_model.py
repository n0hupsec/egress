"""Jitter: the default is a heavy-tailed log-normal, not a uniform window."""
import random

from egress import cli
from egress.collect import pace


def test_default_jitter_is_lognormal():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/"])
    assert args.jitter[0] == "lognormal"
    assert args.jitter[1] > 0 and args.jitter[2] > 0


def test_lognormal_spec_parses():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--jitter", "lognormal:0.7,0.9"])
    assert args.jitter == ("lognormal", 0.7, 0.9)


def test_uniform_window_still_parses():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--jitter", "0.15-0.75"])
    assert args.jitter == (0.15, 0.75)


def test_zero_disables_jitter():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--jitter", "0"])
    assert args.jitter == (0.0, 0.0)


def test_lognormal_wait_is_heavy_tailed():
    rng = random.Random(42)
    slept = []
    for _ in range(2000):
        pace.wait(("lognormal", 0.7, 0.9), sleep=slept.append, rng=rng)
    assert slept
    assert all(pace.JITTER_FLOOR <= value <= pace.JITTER_CAP for value in slept)
    mean = sum(slept) / len(slept)
    variance = sum((value - mean) ** 2 for value in slept) / len(slept)
    cv = (variance ** 0.5) / mean
    assert cv > 0.8


def test_lognormal_median_is_close_to_the_parameter():
    rng = random.Random(7)
    slept = []
    for _ in range(4000):
        pace.wait(("lognormal", 0.7, 0.9), sleep=slept.append, rng=rng)
    slept.sort()
    median = slept[len(slept) // 2]
    assert 0.55 <= median <= 0.85


def test_uniform_wait_is_unchanged():
    rng = random.Random(1)
    slept = []
    for _ in range(500):
        pace.wait((0.15, 0.75), sleep=slept.append, rng=rng)
    assert all(0.15 <= value <= 0.75 for value in slept)


def test_is_enabled_handles_all_forms():
    assert pace.is_enabled(("lognormal", 0.7, 0.9)) is True
    assert pace.is_enabled((0.15, 0.75)) is True
    assert pace.is_enabled((0.0, 0.0)) is False
    assert pace.is_enabled(0) is False
    assert pace.is_enabled(0.5) is True
