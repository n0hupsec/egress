"""Host resolution for the target (SPEC §7)."""
import socket
from urllib.parse import urlsplit


def resolve_host(url, resolver=None):
    resolver = resolver or socket.getaddrinfo
    host = urlsplit(url).hostname
    if not host:
        raise ValueError(f"no host in {url!r}")
    infos = resolver(host, None)
    for info in infos:
        address = info[4][0]
        if ":" not in address:
            return address
    if not infos:
        raise ValueError(f"{host} did not resolve")
    return infos[0][4][0]
