"""Ticket 25 - the SPEC is English and its hash is coherent."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = ROOT / "SPEC.md"
SPANISH = ("objetivo", "sin ", " para ", " desde ", " cuando ", " nunca ", " solo ",
           " los ", " las ", " del ")


def _text():
    return SPEC.read_text(encoding="utf-8")


def test_no_spanish_words_left():
    low = _text().lower()
    for word in SPANISH:
        assert word not in low, word


def test_every_section_is_kept():
    assert len(re.findall(r"(?m)^## §\d", _text())) >= 28


def test_section_numbers_are_sequential():
    numbers = [int(n) for n in re.findall(r"(?m)^## §(\d+)", _text())]
    assert numbers == sorted(numbers)


def test_hash_line_matches_the_hash_file():
    line = re.search(r"(?m)^hash: (\w+)$", _text()).group(1)
    assert line == (ROOT / "SPEC.sha256").read_text(encoding="utf-8").split()[0]
