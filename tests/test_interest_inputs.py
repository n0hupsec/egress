"""Ticket 24 - interest inputs derived from the finding."""
from types import SimpleNamespace

from egress import app, pipeline
from egress.analyze import Finding
from egress.model.interest import compute_interest

UNKNOWN = SimpleNamespace(level="unknown")


def _raw(kind, value):
    return pipeline.raw_hypotheses([Finding(kind, value, "")], "203.0.113.10")[0]


def _interest(kind, value):
    return app._interest(_raw(kind, value), UNKNOWN)


# --- acceptance 1: an internal admin host outranks a plain endpoint -----
def test_admin_hostname_outranks_a_plain_endpoint():
    assert _interest("internal_hostname", "admin.dmz.example") > _interest(
        "js_endpoint", "/s.js"
    )


# --- acceptance 2: vpn names get the pivot and the role -----------------
def test_vpn_name_gets_the_pivot_and_the_role():
    raw = _raw("internal_hostname", "vpn.dmz.example")
    assert raw["role"] == "vpn"
    assert raw["pivot"] is True


def test_plain_endpoint_keeps_the_web_role():
    assert _raw("js_endpoint", "/s.js")["role"] == "web"


# --- acceptance 3: hidden and API paths carry a signal ------------------
def test_disallowed_path_carries_a_signal():
    assert _raw("disallowed_path", "/backup")["signal"] == "preauth"


def test_api_base_carries_a_signal():
    assert _raw("api_base", "https://dmz.example/api")["signal"] == "preauth"


def test_plain_endpoint_has_no_signal():
    assert _raw("js_endpoint", "/s.js")["signal"] is None


# --- acceptance 4: hint points are capped by the model ------------------
def test_hint_points_are_capped():
    assert compute_interest({"name_hints": 2}) == compute_interest({"name_hints": 9})


def test_hint_count_is_recorded():
    assert _raw("internal_hostname", "admin db vpn")["name_hints"] == 3


# --- acceptance 5: has_shell defaults to true ---------------------------
def test_has_shell_defaults_to_true():
    raw = _raw("js_endpoint", "/s.js")
    raw.pop("has_shell", None)
    assert app._interest(raw, UNKNOWN) == app._interest({**raw, "has_shell": True}, UNKNOWN)


# --- acceptance 6: every kind has a base above zero ---------------------
def test_every_kind_has_a_base():
    assert pipeline.BASE_BY_KIND
    assert all(base > 0 for base in pipeline.BASE_BY_KIND.values())


def test_without_hints_the_interest_is_still_positive():
    assert _interest("js_endpoint", "/s.js") > 0

def test_the_path_depth_is_derived_from_the_value():
    assert pipeline._interest_inputs("js_endpoint", "/a/b/c")["path_depth"] == 3
    assert pipeline._interest_inputs("js_endpoint", "https://a.example/x")["path_depth"] == 1
