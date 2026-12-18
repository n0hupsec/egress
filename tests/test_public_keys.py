"""Public keys are not secrets; /api-fetch is not an API base."""
from egress.analyze import extract


def test_turnstile_site_key_is_not_a_secret_candidate():
    assert extract.secret_candidates('sitekey = "0x4AAAAAAB5UiAgmkGtdUBSR"') == []


def test_stripe_publishable_key_is_not_a_secret_candidate():
    assert extract.secret_candidates('publishable_key = "pk_live_Ab3dEf7hIj9kLm2nOp5qRs"') == []


def test_stripe_secret_key_is_still_a_candidate():
    values = extract.secret_candidates('api_key: "sk_live_4Qm2Xr9Tb1Vn"')
    assert "sk_live_4Qm2Xr9Tb1Vn" in values


def test_api_fetch_is_not_an_api_base():
    assert extract.api_bases("https://a.example/js/dist/api-fetch.min.js") == []


def test_a_real_api_base_still_matches():
    assert "https://a.example/api/v1/users" in extract.api_bases("see https://a.example/api/v1/users")
    assert "/api/v2/search.json" in extract.api_bases('"/api/v2/search.json"')
