"""Ticket 10 - RESOLVE signals, evidence and verdicts."""
import pytest

from egress.infer.resolve import resolve, score

ORIGIN = ["cert_san_on_ip", "cert_san_on_ip", "non_cdn_ports"]
EDGE = ["cf_ray_header", "cf_ray_header", "cf_ray_header"]


# --- acceptance 6 and 7: each side can win ---------------------------------
def test_origin_signals_win():
    result = resolve(ORIGIN)
    assert result.verdict == "origin"
    assert result.p_origin > result.p_edge


def test_edge_signals_win():
    result = resolve(EDGE)
    assert result.verdict == "edge"
    assert result.p_edge > result.p_origin


# --- acceptance 8: only edge declares the origin as hypothesis -------------
def test_edge_declares_the_origin_as_hypothesis():
    assert resolve(EDGE).origin_as_hypothesis is True
    assert resolve(ORIGIN).origin_as_hypothesis is False
    assert resolve([]).origin_as_hypothesis is False


# --- acceptance 9: evidence and normalisation ------------------------------
def test_probabilities_sum_to_one():
    p_origin, p_edge, _ = score(["cert_san_on_ip", "cf_ray_header"])
    assert p_origin + p_edge == pytest.approx(1.0)


def test_each_signal_carries_its_evidence():
    _, _, evidence = score(["cert_san_on_ip", "cf_ray_header"])
    assert {name for name, _, _ in evidence} == {"cert_san_on_ip", "cf_ray_header"}
    assert {side for _, side, _ in evidence} == {"origin", "edge"}
    assert all(text for _, _, text in evidence)


def test_unknown_signal_is_ignored():
    assert score(["inventada"]) == (0.5, 0.5, ())


# --- verdict edges ---------------------------------------------------------
def test_no_signal_is_unknown_with_even_probabilities():
    result = resolve([])
    assert result.verdict == "unknown"
    assert (result.p_origin, result.p_edge) == (0.5, 0.5)


def test_balanced_signals_stay_unknown():
    assert resolve(["cert_san_on_ip", "cf_ray_header"]).verdict == "unknown"


def test_repeated_signal_counts_once():
    assert score(["cf_ray_header", "cf_ray_header"]) == score(["cf_ray_header"])
