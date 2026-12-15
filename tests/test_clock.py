"""Ticket 23 - the clock defaults to real time."""
import time

from egress.state import Machine


def test_default_clock_is_real_time():
    assert Machine().clock() > 1_000_000_000


def test_injected_clock_wins():
    assert Machine(clock=lambda: 42.0).clock() == 42.0


def test_timeline_uses_the_clock():
    machine = Machine(clock=lambda: 7.0)
    machine._go("RECON_EXT")
    assert machine.timeline[-1][1] == 7.0


def test_clock_is_close_to_now():
    assert abs(Machine().clock() - time.time()) < 5
