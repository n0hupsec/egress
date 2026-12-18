"""Shared fixtures. Nothing stubs the host: the tool never reads it."""


import pytest
from egress import pipeline as _pipeline

_REAL_HAS_AAAA = _pipeline._has_aaaa
_REAL_PTR_OF = _pipeline._ptr_of


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch):
    """Tests must not make real DNS lookups (SPEC 25)."""
    monkeypatch.setattr(_pipeline, "_has_aaaa", lambda host: False)
    monkeypatch.setattr(_pipeline, "_ptr_of", lambda ip: "")


@pytest.fixture
def real_has_aaaa():
    return _REAL_HAS_AAAA


@pytest.fixture
def real_ptr_of():
    return _REAL_PTR_OF
