"""Topology A signals from the OBSERVE_HOST batch (SPEC §11).

A is a routing fact, never a page fact. An internal hostname seen in the DMZ
page only says that something internal exists; it does not say that the auditor
has a route to it. A requires an RFC1918 route beyond the local subnet, or a
second interface carrying one.
"""
import ipaddress

_RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def _network(route):
    try:
        return ipaddress.IPv4Network(f"{route.destination}/{route.mask}", strict=False)
    except (AttributeError, TypeError, ValueError):
        return None


def _private(network):
    return any(network.subnet_of(block) for block in _RFC1918)


def a_signals(batch):
    """Decisive A signals, one string per network, deduplicated."""
    routes = batch.value("routes") or ()
    out = []
    seen = set()
    ifaces = set()
    for route in routes:
        network = _network(route)
        if network is None or network.prefixlen == 0 or not _private(network):
            continue
        ifaces.add(getattr(route, "iface", ""))
        if network.with_prefixlen in seen or str(getattr(route, "gateway", "")) == "0.0.0.0":
            continue
        seen.add(network.with_prefixlen)
        out.append(f"rfc1918_route:{network.with_prefixlen}")
        if str(getattr(route, "gateway", "")) == "0.0.0.0":
            continue
    ifaces.discard("")
    if len(ifaces) > 1:
        out.append("second_interface_with_private_route:" + ",".join(sorted(ifaces)))
    return out
