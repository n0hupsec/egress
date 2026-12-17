"""F8.4: the image installs the package and the build context is trimmed."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_installs_the_package():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "pip install" in text


def test_dockerignore_excludes_the_heavy_dirs():
    text = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for entry in ("reports/", "docs/", "tests/", "lab/", "dev/"):
        assert entry in text
