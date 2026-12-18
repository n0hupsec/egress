"""Guardianes de la sesion de auditoria: fijan lo que se rompio una vez."""
import hashlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _src(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def test_no_scrips_sueltos_en_la_raiz():
    assert [p.name for p in ROOT.glob("*.py")] == []


def test_interest_pasa_target():
    assert "_interest_inputs(raw, honeypot, target)" in _src("egress/app.py")


def test_cdn_cachea_por_path():
    assert "_RANGES = {}" in _src("egress/infer/cdn.py")


def test_scan_usa_rng_inyectado():
    assert 'getattr(machine, "rng"' in _src("egress/app.py")


def test_ssrf_comprueba_listener_degradado():
    seg = _src("egress/app.py")
    i = seg.index("def _posture(")
    assert "note" in seg[i:i + 3000]


def test_no_hay_time_monotonic_en_app():
    assert "time.monotonic" not in _src("egress/app.py")


def test_discovery_presente():
    assert "_append_discovered" in _src("egress/app.py")


def test_spec_hash_cuadra():
    spec = (ROOT / "SPEC.md").read_text(encoding="utf-8-sig")
    lines = spec.replace("\r", "").replace("\ufeff", "").split("\n")
    norm = "\n".join("hash:" if line.startswith("hash:") else line for line in lines)
    got = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    want = (ROOT / "SPEC.sha256").read_text(encoding="utf-8").strip().split()[0]
    assert got == want


def test_header_tiene_21_campos():
    from egress.report.header import FIELDS
    assert len(FIELDS) == 21
    assert "spent" in FIELDS and "blocked" in FIELDS


@pytest.mark.parametrize("name", ["README.md", "README.es.md"])
def test_readme_vallas_pares(name):
    t = (ROOT / name).read_text(encoding="utf-8")
    assert sum(1 for line in t.splitlines() if line.strip() == "```") % 2 == 0


@pytest.mark.parametrize("name", ["README.md", "README.es.md"])
def test_readme_sin_em_dash(name):
    assert chr(8212) not in (ROOT / name).read_text(encoding="utf-8")


def test_dev_driver_preload_existe():
    driver = _src("dev/driver.py")
    i = driver.find("PRELOAD")
    if i < 0:
        pytest.skip("PRELOAD no encontrado")
    j = driver.find("]", i)
    block = driver[i:j]
    for lit in re.findall(r'"([^"]+)"', block):
        assert (ROOT / lit).exists(), lit


def test_flags_retiradas_no_vuelven():
    from egress import cli
    parser = cli._parser()
    for flag in ("--syn", "--all"):
        with pytest.raises(SystemExit):
            parser.parse_args(["https://dmz.example/", flag])


def test_reports_tiene_los_cuatro():
    names = {p.name for p in (ROOT / "reports").glob("*.md")}
    for n in ("lab-passive-min-budget.md", "lab-active-max-budget.md",
              "web-passive-min-budget.md", "web-active-max-budget.md", "README.md"):
        assert n in names


def test_conftest_stubea_has_aaaa():
    assert "_has_aaaa" in _src("tests/conftest.py")


def test_iconos_existen():
    ico = ROOT / "egress" / "data" / "egress.ico"
    png = ROOT / "egress" / "data" / "egress.png"
    assert ico.is_file() and png.is_file()
    assert ico.read_bytes()[:4] == b"\x00\x00\x01\x00"
    assert png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_extract_masks_anchors():
    src = _src("egress/analyze/extract.py")
    assert "ANCHOR_RE" in src
    assert "_mask_anchors" in src


def test_extract_endpoint_shaped():
    assert "_endpoint_shaped" in _src("egress/analyze/extract.py")


def test_pipeline_ptr_of():
    assert "_ptr_of" in _src("egress/pipeline.py")


def test_extract_host_context_json_keys():
    assert "upstream|backend" in _src("egress/analyze/extract.py")
