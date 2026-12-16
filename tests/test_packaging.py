"""Ticket 16 - packaging metadata, licence and the lab checklist."""
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_console_script_is_declared():
    assert _project()["scripts"]["egress"] == "egress.cli:main"


def test_runtime_dependencies_are_declared():
    names = sorted(
        dep.split(">")[0].split("=")[0].strip().lower()
        for dep in _project()["dependencies"]
    )
    assert names == ["cryptography", "curl_cffi"]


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

def test_bundled_data_is_declared_as_package_data():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["tool"]["setuptools"]["package-data"]["egress"] == ["data/*", "fixtures/*.json"]


def test_the_engine_resolves_its_data_inside_the_package():
    from importlib.resources import files

    for name in ("opsec.yaml", "ports_by_role.yaml", "cves.json"):
        assert (files("egress.analyze").parent / "data" / name).is_file()

def test_the_fake_transport_ships_inside_the_package():
    from importlib.resources import files

    assert (files("egress.fixtures") / "e2e_observations.json").is_file()
