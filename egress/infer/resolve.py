"""RESOLVE: origin against edge signals, with evidence (SPEC §10; ticket 10)."""
from dataclasses import dataclass

ORIGIN_SIGNALS = {
    "a_direct_datacenter": ("A directo a datacenter", 0.9),
    "cert_san_on_ip": ("SAN del certificado en la IP", 0.8),
    "same_app_by_ip": ("misma app servida por IP", 0.6),
    "non_cdn_ports": ("puertos no-CDN abiertos", 0.5),
    "aaaa_unproxied": ("AAAA no proxificada", 0.4),
    "subdomain_unproxied": ("subdominio no proxificado", 0.4),
    "dns_history": ("historico DNS", 0.3),
}
EDGE_SIGNALS = {
    "cname_to_cdn": ("CNAME a CDN", 0.9),
    "cdn_asn": ("ASN de CDN", 0.8),
    "cf_ray_header": ("cabecera cf-ray o equivalente", 0.7),
    "edge_page_by_ip": ("pagina de borde servida por IP", 0.7),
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