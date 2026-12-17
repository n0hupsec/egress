"""Honeypot signals derived from already collected data (SPEC §21; ticket 20)."""
import hashlib
import socket
from dataclasses import dataclass

CATCH_ALL_DECISIVE = 3
CATCH_ALL_SUPPORTING = 2
RESOURCE_EXT = (".js", ".json", ".map")


@dataclass(frozen=True)
class Signal:
    weight: str
    ruled_out: bool
    executed: bool
    explanation: str
    alternative: str


def _digest(page):
    return hashlib.sha256(page.body.encode("utf-8", "surrogateescape")).hexdigest()


def catch_all(pages, not_found=(), profile="onprem_ngfw"):
    """A repeated body. A 200 on the unknown path is a router fallback, not a honeypot."""
    cloud = profile == "cloud"
    html = [p for p in pages if not p.url.split("?")[0].endswith(RESOURCE_EXT)]
    if not html:
        return None
    root = html[0]
    if not_found and _digest(not_found[0]) == _digest(root):
        if not_found[0].status == 200:
            return Signal(
                "supporting", True, True,
                "router fallback: the unknown path answers 200 with the root body",
                "a single-page app serves its shell for any path",
            )
        return Signal(
            "decisive", True, True,
            "catch-all: the unknown path repeats the root body",
            "a CMS may serve the same 200 page for any path",
        )
    if len(html) < (1 if cloud else CATCH_ALL_SUPPORTING):
        return None
    if len({_digest(page) for page in html}) != 1:
        return None
    weight = "decisive" if len(html) >= (1 if cloud else CATCH_ALL_DECISIVE) else "supporting"
    return Signal(
        weight, True, True,
        f"catch-all: {len(html)} paths return the same body",
        "a CMS may serve the same 200 page for any path",
    )


def missing_etag(pages):
    if not pages:
        return None
    if any("etag" in {key.lower() for key in page.headers} for page in pages):
        return None
    return Signal(
        "supporting",
        True,
        True,
        "no ETag or Last-Modified in the responses",
        "a proxy may strip them",
    )


def unresolvable_from_outside(hosts, resolver=None):
    """Internal names that do not resolve from outside: a split-horizon tell.

    A bare name (no dot) cannot resolve from the internet by definition, so it
    counts without a lookup. A dotted name is looked up; if any resolves, the
    signal is absent.
    """
    names = [str(host) for host in (hosts or ()) if host]
    if not names:
        return None
    resolve = resolver or socket.getaddrinfo
    for name in names:
        if "." not in name:
            continue
        try:
            resolve(name, None)
            return None
        except (OSError, socket.gaierror):
            continue
    return Signal(
        "supporting",
        True,
        True,
        "internal names do not resolve from outside",
        "a split-horizon resolver may hide them",
    )


def missing_ptr(neighbours):
    if not neighbours:
        return None
    if any(neighbour.name for neighbour in neighbours):
        return None
    return Signal(
        "supporting",
        True,
        True,
        "internal neighbours without PTR",
        "a small DMZ may not publish reverse records",
    )


def derive(recon, neighbours=(), profile="onprem_ngfw", resolver=None):
    pages = list(recon.pages)
    not_found = list(getattr(recon, "not_found", ()))
    html = [p for p in pages if not p.url.split("?")[0].endswith(RESOURCE_EXT)]
    out = []
    for candidate in (
        catch_all(pages, not_found, profile),
        missing_etag(html + not_found),
        unresolvable_from_outside(neighbours, resolver=resolver),
    ):
        if candidate is not None:
            out.append(candidate)
    return tuple(out)
