"""Deliberate pacing for directed traffic (SPEC 15).

The tool never sleeps by accident; this module is the only place where it
sleeps on purpose, and verify.ps1 knows about it.
"""
import random
import time


def wait(window, sleep=time.sleep):
    """Sleep a random point in the window so the cadence is not a signature.

    A bare number means "somewhere between zero and that"; a pair is an
    explicit window. Nothing here is ever a fixed interval.
    """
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
        sleep(random.uniform(low, high))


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
