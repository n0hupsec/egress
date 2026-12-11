"""Ticket 16 - packaging metadata, licence and the lab checklist."""
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_console_script_is_declared():
    assert _project()["scripts"]["egress"] == "egress.cli:main"


def test_no_runtime_dependencies():
    assert _project()["dependencies"] == []


def test_python_floor_is_311():
    assert _project()["requires-python"] == ">=3.11"


def test_license_is_gpl3_or_later():
    license_field = _project()["license"]
    text = license_field if isinstance(license_field, str) else license_field["text"]
    assert "GPL-3.0" in text


def test_license_file_names_the_gpl():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "GNU General Public License" in text
    assert "version 3" in text


def test_lab_checklist_has_every_section():
    text = (ROOT / "LAB.md").read_text(encoding="utf-8")
    for heading in ("## Preparation", "## Capture", "## Criteria", "## What invalidates the run", "## Record"):
        assert heading in text


def test_build_backend_is_setuptools():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["build-system"]["build-backend"] == "setuptools.build_meta"