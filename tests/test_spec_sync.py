"""F8.5: SPEC matches the code on the points that drifted."""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "SPEC.md"


def _text():
    return SPEC.read_text(encoding="utf-8-sig")


def test_spec_path_depth_matches_the_code():
    from egress.model.interest import DEPTH_CAP, DEPTH_EACH

    assert f"+ path_depth (+{DEPTH_EACH} each, cap +{DEPTH_CAP})" in _text()


def test_spec_honeypot_arithmetic_is_stated():
    assert "decisive=3, supporting=1, exact=5" in _text()


def test_spec_classify_describes_the_kind_map():
    assert "KIND_MAP" in _text()


def test_spec_recon_lists_only_what_is_done():
    assert "ASN, WHOIS" not in _text()


def test_spec_hash_matches():
    text = SPEC.read_text(encoding="utf-8-sig")
    normalized = text.replace("\r", "").replace("\ufeff", "")
    normalized = re.sub(r"(?m)^hash:.*$", "hash:", normalized)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    want = (ROOT / "SPEC.sha256").read_text(encoding="utf-8").strip().split()[0]
    assert digest == want
