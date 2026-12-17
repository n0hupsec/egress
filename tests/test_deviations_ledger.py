"""F0.3: a closed deviation added after the squash must link its test."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "DEVIATIONS.md"
GRANDFATHERED = {"55117e8"}
LINK = re.compile(r"tests:\s*([^\s,]+)::([^\s,]+)")
COMMIT = re.compile(r"`([0-9a-f]{7,40})`")


def _closed_rows(text):
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == "## Closed":
            start = index
            break
    if start is None:
        return []
    rows = []
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        if line.startswith("- "):
            rows.append(line)
    return rows


def _violations(text):
    out = []
    for row in _closed_rows(text):
        if LINK.search(row):
            continue
        commits = set(COMMIT.findall(row))
        if not (commits & GRANDFATHERED):
            out.append(row)
    return out


def test_the_ledger_states_the_rule():
    assert "tests: <file>::<test>" in LEDGER.read_text(encoding="utf-8")


def test_the_ledger_has_closed_rows():
    assert len(_closed_rows(LEDGER.read_text(encoding="utf-8"))) > 10


def test_no_closed_row_violates_the_rule():
    assert _violations(LEDGER.read_text(encoding="utf-8")) == []


def test_every_linked_test_exists():
    for row in _closed_rows(LEDGER.read_text(encoding="utf-8")):
        for file, test in LINK.findall(row):
            path = ROOT / file
            assert path.is_file(), f"missing test file {file} in: {row}"
            assert f"def {test}" in path.read_text(encoding="utf-8"), (
                f"missing test {test} in {file} for: {row}"
            )


def test_a_new_row_without_a_test_is_a_violation():
    text = "## Closed\n\n- Something new - `abc1234`.\n"
    assert _violations(text) == ["- Something new - `abc1234`."]


def test_a_grandfathered_row_is_not_a_violation():
    text = "## Closed\n\n- Old thing - `55117e8`.\n"
    assert _violations(text) == []


def test_a_row_with_a_test_link_is_not_a_violation():
    text = "## Closed\n\n- New thing - `abc1234` - tests: tests/test_x.py::test_y\n"
    assert _violations(text) == []
