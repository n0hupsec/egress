"""F0.1: verify.ps1 is versioned and not ignored."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_verify_script_exists():
    assert (ROOT / "verify.ps1").is_file()


def test_gitignore_does_not_list_verify_ps1():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    entries = [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
    assert "verify.ps1" not in entries
