"""Fix 1/2 [05b] — md command code block and position-based green. python -m pytest"""
from egress.report.render import ANSI_GREEN, render


def _lines(main, candidates=(), **kw):
    return render(list(main), list(candidates), fmt="md", **kw).text.splitlines()


# Fix 1: a blank line precedes the command line
def test_blank_line_precedes_command():
    lines = _lines([{"id": "m1", "has_direct_observation": True, "interest": 0,
                     "hypothesis": "h", "command": "nc -vz h 22"}])
    idx = next(i for i, ln in enumerate(lines) if ln.endswith("nc -vz h 22"))
    assert lines[idx - 1] == ""


# Fix 1: command line starts with exactly 4 spaces + "$ "
def test_command_line_is_four_spaces_and_dollar():
    lines = _lines([{"id": "m1", "has_direct_observation": True, "interest": 0,
                     "command": "cmd"}])
    cmd_line = next(ln for ln in lines if "$ cmd" in ln)
    assert cmd_line == "    $ cmd"
    assert cmd_line.startswith("    $ ")
    assert not cmd_line.startswith("     ")  # not 5+ spaces


# Fix 1: no ANSI inside the command, even for a green item with color=True
def test_command_has_no_ansi_even_when_green():
    main = [{"id": "m1", "has_direct_observation": True, "signal": "preauth",
             "command": "secret-cmd"}]
    lines = render(main, [], fmt="md", color=True).text.splitlines()
    head = next(ln for ln in lines if "m1" in ln)
    cmd_line = next(ln for ln in lines if "secret-cmd" in ln)
    assert ANSI_GREEN in head           # the label is colored
    assert ANSI_GREEN not in cmd_line   # the command is not
    assert "\x1b[" not in cmd_line


# Fix 1: an item without command leaves no dangling blank line in its block
def test_item_without_command_has_no_dangling_blank():
    lines = _lines([{"id": "m1", "hypothesis": "h"}])
    start = lines.index("MAIN")
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("[1] "))
    body = [lines[start]] + lines[end:]
    assert body == ["MAIN", "[1] m1", "    h", "", "CANDIDATES"]
    assert "$ " not in "\n".join(lines)


# Fix 2: green decided by position, not id — two items without id
def test_green_by_position_without_ids_md():
    main = [{"has_direct_observation": True, "signal": "preauth"},
            {"has_direct_observation": True}]  # no signal, interest 0 -> not green
    lines = render(main, [], fmt="md").text.splitlines()
    start = lines.index("MAIN")
    heads = [l.split("m", 1)[1] if l.startswith("\x1b[") else l for l in lines[start:]]
    main_heads = [l for l in heads if l.startswith("[") and l[1:2].isdigit()][:2]
    assert "[+]" in main_heads[0]
    assert "[+]" not in main_heads[1]


def test_green_by_position_without_ids_json():
    main = [{"has_direct_observation": True, "signal": "preauth"},
            {"has_direct_observation": True}]
    data = render(main, [], fmt="json").data
    assert data["main"][0]["green"] is True
    assert data["main"][1]["green"] is False
    assert data["main"][0]["marker"] == "[+]"
    assert data["main"][1]["marker"] == ""
