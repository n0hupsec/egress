"""F8.6: the retired OBSERVE_HOST kinds are gone from KINDS."""
from egress.model.hypothesis import KINDS


def test_observe_kinds_are_gone():
    for kind in ("iface", "neigh", "socket", "mount", "resolv", "route"):
        assert kind not in KINDS


def test_the_remaining_observe_kinds_stay():
    for kind in ("port_state", "dns_record", "tls_banner", "rdns"):
        assert kind in KINDS
