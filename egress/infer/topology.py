"""Topology classification (SPEC §11 CLASSIFY).

A requires >=1 decisive A signal (RFC1918 route beyond the local subnet, or a
second interface with a private address). B requires >=4 B signals and zero A.
Anything else is unknown, which emits both deliverables in separate branches.
A later contradiction drops the class to unknown.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Topology:
    klass: str
    branches: tuple


def classify_topology(a_signals, b_signals, *, contradiction: bool = False) -> Topology:
    a = len(list(a_signals))
    b = len(list(b_signals))

    if contradiction:
        klass = "unknown"
    elif a >= 1:
        klass = "A"
    elif b >= 4:  # never B below four signals, and only with zero A
        klass = "B"
    else:
        klass = "unknown"

    branches = ("A", "B") if klass == "unknown" else (klass,)
    return Topology(klass, branches)
