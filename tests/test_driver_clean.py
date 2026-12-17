"""F8.2: the implementer driver is clean and openai is a dev dependency."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "dev" / "driver.py"


def _text():
    return DRIVER.read_text(encoding="utf-8")


def test_trace_is_not_preloaded():
    assert '"TRACE.md"' not in _text()


def test_done_is_the_only_stop_word():
    assert "LISTO" not in _text()


def test_forbidden_dirs_is_gone():
    assert "FORBIDDEN_DIRS" not in _text()


def test_ticket_is_optional():
    line = next(l for l in _text().splitlines() if "--ticket" in l and "add_argument" in l)
    assert "required=True" not in line


def test_openai_is_a_dev_dependency():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "optional-dependencies" in text
    assert "openai" in text
