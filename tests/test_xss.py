"""Ticket 12 - static XSS grading."""
import pathlib

from egress.analyze.xss import LEVELS, detect

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
CSP_HEADERS = {"Content-Security-Policy": "default-src 'self'"}


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


# --- acceptance 1: a plain panel is only a panel ----------------------------
def test_plain_panel_is_not_green():
    finding = detect(_fixture("xss_plain.html"))
    assert finding.level == "login_panel"
    assert finding.green is False


# --- acceptance 2: reflection plus innerHTML escalates ----------------------
def test_reflection_with_inner_html_is_indicated():
    finding = detect(_fixture("xss_indicated.html"))
    assert finding.level == "login_panel_xss_indicated"
    assert "reflected_unescaped" in finding.signals
    assert "inner_html" in finding.signals


# --- acceptance 3: a CSP stops the escalation ------------------------------
def test_csp_prevents_indicated():
    finding = detect(_fixture("xss_indicated.html"), CSP_HEADERS)
    assert finding.level == "login_panel_xss_candidate"
    assert "csp_missing" not in finding.signals


def test_csp_in_a_meta_tag_prevents_indicated():
    assert detect(_fixture("xss_candidate.html")).level == "login_panel_xss_candidate"


# --- acceptance 4: document.write with the hash ----------------------------
def test_document_write_with_hash_is_indicated():
    finding = detect(_fixture("xss_write.html"))
    assert finding.level == "login_panel_xss_indicated"
    assert "document_write_hash" in finding.signals


# --- acceptance 5: autocomplete on the password ----------------------------
def test_password_without_autocomplete_is_a_signal():
    finding = detect('<form><input type="password"></form>')
    assert "autocomplete_password" in finding.signals


def test_password_with_autocomplete_is_not_a_signal():
    finding = detect('<form><input type="password" autocomplete="off"></form>')
    assert "autocomplete_password" not in finding.signals


# --- acceptance 6 and 8: only indicated is green, never verified ------------
def test_only_indicated_is_green():
    for name in ("xss_plain.html", "xss_candidate.html", "xss_write.html"):
        assert detect(_fixture(name)).green is (name == "xss_write.html")


def test_verified_is_never_a_level():
    assert "verified" not in LEVELS
    assert LEVELS[-1] == "login_panel_xss_indicated"


# --- acceptance 7: no panel, no finding ------------------------------------
def test_no_panel_no_finding():
    assert detect("<html><body>hola</body></html>").level == "none"


def test_password_without_a_form_is_not_a_panel():
    assert detect('<input type="password">').level == "none"
