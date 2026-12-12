"""Honeypot signals derived from already collected data (SPEC §21; ticket 20)."""
import hashlib
from dataclasses import dataclass

CATCH_ALL_DECISIVE = 3
CATCH_ALL_SUPPORTING = 2


@dataclass(frozen=True)
class Signal:
    weight: str
    ruled_out: bool
    executed: bool
    explanation: str
    alternative: str


def _digest(page):
    return hashlib.sha256(page.body.encode("utf-8", "surrogateescape")).hexdigest()


def catch_all(pages):
    if len(pages) < CATCH_ALL_SUPPORTING:
        return None
    if len({_digest(page) for page in pages}) != 1:
        return None
    weight = "decisive" if len(pages) >= CATCH_ALL_DECISIVE else "supporting"
    return Signal(
        weight,
        True,
        True,
        f"catch-all: {len(pages)} paths return the same body",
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


def derive(recon, neighbours=()):
    out = []
    for candidate in (
        catch_all(list(recon.pages) + list(getattr(recon, "not_found", ()))),
        missing_etag(list(recon.pages) + list(getattr(recon, "not_found", ()))),
        missing_ptr(neighbours),
    ):
        if candidate is not None:
            out.append(candidate)
    return tuple(out)