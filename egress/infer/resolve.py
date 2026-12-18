"""RESOLVE: origin against edge signals, with evidence (SPEC §10; ticket 10)."""
from dataclasses import dataclass

ORIGIN_SIGNALS = {
    "a_direct_datacenter": ("A directly to a datacenter", 0.9),
    "cert_san_on_ip": ("certificate SAN on the IP", 0.8),
    "non_cdn_ports": ("non-CDN ports open", 0.5),
    "aaaa_unproxied": ("AAAA not proxied", 0.4),
}
EDGE_SIGNALS = {
    "cdn_asn": ("CDN ASN", 0.8),
    "cdn_ptr": ("CDN PTR", 0.7),
    "cf_ray_header": ("cf-ray header or equivalent", 0.7),
}
ORIGIN_FLOOR = 0.6
EDGE_CEILING = 0.4


@dataclass(frozen=True)
class Result:
    p_origin: float
    p_edge: float
    evidence: tuple
    verdict: str
    origin_as_hypothesis: bool


def score(signals):
    present = list(dict.fromkeys(signals))
    origin = sum(ORIGIN_SIGNALS[name][1] for name in present if name in ORIGIN_SIGNALS)
    edge = sum(EDGE_SIGNALS[name][1] for name in present if name in EDGE_SIGNALS)
    evidence = tuple(
        (name, "origin", ORIGIN_SIGNALS[name][0])
        for name in present
        if name in ORIGIN_SIGNALS
    ) + tuple(
        (name, "edge", EDGE_SIGNALS[name][0])
        for name in present
        if name in EDGE_SIGNALS
    )
    total = origin + edge
    if total == 0:
        return 0.5, 0.5, evidence
    return origin / total, edge / total, evidence


def resolve(signals):
    p_origin, p_edge, evidence = score(signals)
    if not evidence:
        verdict = "unknown"
    elif p_origin >= ORIGIN_FLOOR:
        verdict = "origin"
    elif p_origin <= EDGE_CEILING:
        verdict = "edge"
    else:
        verdict = "unknown"
    return Result(p_origin, p_edge, evidence, verdict, verdict == "edge")
