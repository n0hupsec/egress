"""What counts as a local host: private, unqualified or a private suffix."""
import ipaddress

PRIVATE_SUFFIXES = (".local", ".test", ".internal", ".lan", ".home", ".corp", ".localhost")


def is_local_host(host):
    """Local, private or unqualified: something the DMZ could actually answer."""
    if not host:
        return True
    if host == "localhost" or host.endswith(PRIVATE_SUFFIXES):
        return True
    if "." not in host:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local
