"""Deliberate pacing for directed traffic (SPEC 15).

The tool never sleeps by accident; this module is the only place where it
sleeps on purpose, and verify.ps1 knows about it.
"""
import random
import time


def wait(seconds, sleep=time.sleep):
    """Sleep a random slice of `seconds` so the cadence is not a signature."""
    try:
        span = float(seconds or 0)
    except (TypeError, ValueError):
        return
    if span > 0:
        sleep(random.uniform(0, span))
