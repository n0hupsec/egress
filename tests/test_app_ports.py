"""Hardening: ports already known survive the local socket read."""



class _Machine:
    is_root = True
    open_ports = (22,)


