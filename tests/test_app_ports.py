"""Hardening: ports already known survive the local socket read."""
from types import SimpleNamespace

from egress import app


class _Machine:
    is_root = True
    open_ports = (22,)


