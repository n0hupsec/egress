"""F0.2: the guard workflow runs on push to main, not only on pull requests."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / ".github" / "workflows" / "guard.yml"


def _on_block():
    lines = GUARD.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "on:")
    block = []
    for line in lines[start + 1:]:
        if line and not line.startswith(" "):
            break
        block.append(line)
    return "\n".join(block)


def test_guard_runs_on_push_to_main():
    block = _on_block()
    assert "push:" in block
    assert "main" in block


def test_guard_still_runs_on_pull_request():
    assert "pull_request" in _on_block()
