"""Deliberate pacing for directed traffic (SPEC 15).

The tool never sleeps by accident; this module is the only place where it
sleeps on purpose, and verify.ps1 knows about it.
"""
import math
import random
import time

JITTER_FLOOR = 0.05
JITTER_CAP = 10.0


def is_enabled(window):
    """True when this window would sleep at all."""
    if isinstance(window, (tuple, list)):
        if len(window) == 3 and window[0] == "lognormal":
            try:
                return float(window[1]) > 0 and float(window[2]) > 0
            except (TypeError, ValueError):
                return False
        if len(window) == 2:
            try:
                return float(window[1]) > float(window[0] or 0)
            except (TypeError, ValueError):
                return False
        return False
    try:
        return float(window or 0) > 0
    except (TypeError, ValueError):
        return False


def wait(window, sleep=time.sleep, rng=None):
    """Sleep a random point in the window so the cadence is not a signature.

    ("lognormal", median, sigma) is the default: a heavy-tailed model with
    CV > 1, so short gaps and occasional long pauses look like a person
    reading responses. A pair is an explicit uniform window; a bare number
    means "somewhere between zero and that". Nothing here is ever a fixed
    interval.
    """
    source = rng or random
    if isinstance(window, (tuple, list)) and len(window) == 3 and window[0] == "lognormal":
        try:
            median = float(window[1])
            sigma = float(window[2])
        except (TypeError, ValueError):
            return
        if median <= 0 or sigma <= 0:
            return
        value = source.lognormvariate(math.log(median), sigma)
        sleep(min(max(value, JITTER_FLOOR), JITTER_CAP))
        return
    if isinstance(window, (tuple, list)) and len(window) == 2:
        low, high = window
    else:
        low, high = 0, window
    try:
        low = float(low or 0)
        high = float(high or 0)
    except (TypeError, ValueError):
        return
    if high > low:
        sleep(source.uniform(low, high))


def wait_exact(seconds, sleep=time.sleep):
    """Sleep exactly this many seconds; used for a server's Retry-After.

    wait() never sleeps on equal bounds, so a fixed wait needs its own entry
    point. This is still the only module in the tree that sleeps on purpose.
    """
    try:
        seconds = float(seconds or 0)
    except (TypeError, ValueError):
        return
    if seconds > 0:
        sleep(seconds)
