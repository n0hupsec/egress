"""The GUI builds argv for the real CLI and advertises only real flags."""
from egress import cli, gui


def _known_flags():
    known = set()
    for action in cli._parser()._actions:
        known.update(action.option_strings)
    return known


def test_every_flag_the_gui_emits_exists_in_the_cli():
    known = _known_flags()
    for flag in gui.GUI_FLAGS:
        assert flag in known, flag


def test_build_argv_with_only_a_url():
    assert gui.build_argv({"url": "http://a.example/"}) == ["http://a.example/"]


def test_defaults_never_change_the_behaviour():
    argv = gui.build_argv({
        "url": "http://a.example/",
        "noise": "normal",
        "profile": "onprem_ngfw",
        "format": "md",
        "transport": "real",
    })
    assert argv == ["http://a.example/"]


def test_build_argv_maps_flags_and_values():
    argv = gui.build_argv({
        "url": "http://a.example/",
        "confirm": True,
        "no_sources": True,
        "budget": "30",
        "scope": "a.example",
        "noise": "quiet",
        "profile": "cloud",
    })
    assert argv[0] == "http://a.example/"
    assert "--confirm" in argv and "--no-sources" in argv
    assert argv[argv.index("--budget") + 1] == "30"
    assert argv[argv.index("--scope") + 1] == "a.example"
    assert argv[argv.index("--noise") + 1] == "quiet"
    assert argv[argv.index("--profile") + 1] == "cloud"


def test_blank_values_and_unknown_choices_are_ignored():
    argv = gui.build_argv({
        "url": "http://a.example/",
        "budget": "  ",
        "noise": "loud",
        "scope": "",
    })
    assert argv == ["http://a.example/"]


def test_build_argv_parses_with_the_real_parser():
    argv = gui.build_argv({
        "url": "http://a.example/",
        "confirm": True,
        "budget": "5",
        "noise": "quiet",
    })
    args = cli._parser().parse_args(argv)
    assert args.confirm is True
    assert args.budget == 5
    assert args.noise == "quiet"


def test_every_key_has_a_label_and_a_tooltip():
    keys = (
        {"url"}
        | {k for k, _ in gui._CHECKS}
        | {k for k, _ in gui._VALUES}
        | {k for k, _, _ in gui._CHOICES}
    )
    assert keys <= set(gui._LABELS)
    assert keys <= set(gui._HELP)
    for key in keys:
        assert gui._HELP[key].strip()


def test_available_profiles_lists_known_profiles():
    import pytest
    try:
        from egress.collect.impersonate import _supported_profiles
        known = _supported_profiles()
    except Exception:
        known = None
    if not known:
        pytest.skip("curl_cffi not installed")
    profs = gui.available_profiles()
    assert profs[0] == ""
    assert "none" in profs
    assert any(p.startswith("chrome") for p in profs)
