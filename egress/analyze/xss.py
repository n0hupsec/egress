"""Static XSS grading on a cached login panel (SPEC §22; ticket 12)."""
import re
from dataclasses import dataclass

LEVELS = (
    "none",
    "login_panel",
    "login_panel_xss_candidate",
    "login_panel_xss_indicated",
)
PASSWORD_RE = re.compile(r"(?i)<input[^>]*type=[\"']password[\"']")
FORM_RE = re.compile(r"(?i)<form")
INNER_RE = re.compile(r"innerHTML")
WRITE_RE = re.compile(r"document\.write")
HASH_RE = re.compile(r"location\.hash")
CSP_RE = re.compile(r"(?i)content-security-policy")
AUTOCOMPLETE_RE = re.compile(r"(?i)autocomplete\s*=")
NAME_RE = re.compile(r"(?i)name=[\"']([A-Za-z0-9_\-]+)[\"']")


@dataclass(frozen=True)
class Finding:
    level: str
    green: bool
    signals: tuple


def _reflected(text):
    names = set(NAME_RE.findall(text))
    if not names:
        return False
    for sink in ("innerHTML", "document.write"):
        for match in re.finditer(re.escape(sink), text):
            window = text[match.end():match.end() + 160]
            if any(name in window for name in names):
                return True
    return False


def _has_csp(text, headers):
    if headers and any(key.lower() == "content-security-policy" for key in headers):
        return True
    return bool(CSP_RE.search(text))


def _autocomplete_missing(text):
    for match in PASSWORD_RE.finditer(text):
        window = text[match.start():match.end() + 60]
        if not AUTOCOMPLETE_RE.search(window):
            return True
    return False


def detect(text, headers=None):
    if not PASSWORD_RE.search(text) or not FORM_RE.search(text):
        return Finding("none", False, ())

    signals = []
    if _reflected(text):
        signals.append("reflected_unescaped")
    if INNER_RE.search(text):
        signals.append("inner_html")
    if WRITE_RE.search(text) and HASH_RE.search(text):
        signals.append("document_write_hash")
    if not _has_csp(text, headers):
        signals.append("csp_missing")
    if _autocomplete_missing(text):
        signals.append("autocomplete_password")

    sinks = {"reflected_unescaped", "inner_html", "document_write_hash"} & set(signals)
    if not sinks:
        level = "login_panel"
    elif "csp_missing" in signals and (
        "document_write_hash" in signals
        or {"reflected_unescaped", "inner_html"} <= set(signals)
    ):
        level = "login_panel_xss_indicated"
    else:
        level = "login_panel_xss_candidate"
    return Finding(level, level == "login_panel_xss_indicated", tuple(sorted(signals)))
