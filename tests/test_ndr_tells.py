"""NDR tells: the baseline path is plausible and gambles are opt-in."""
from types import SimpleNamespace

from egress import app, cli
from egress.collect import recon


def test_baseline_path_is_not_well_known():
    path = recon.baseline_path()
    assert not path.startswith("/.well-known/")
    assert path.startswith("/")


def test_baseline_path_is_random():
    assert recon.baseline_path() != recon.baseline_path()


def test_gambles_are_off_by_default():
    machine = SimpleNamespace(confirm=False, profile="onprem_ngfw")
    actions = app._actions([{"id": "h1", "role": "web", "kind": "api_base"}], machine)
    assert not [a for a in actions if a["id"].startswith("gamble-")]


def test_gambles_run_when_enabled():
    machine = SimpleNamespace(confirm=False, profile="onprem_ngfw", gambles=True)
    actions = app._actions([{"id": "h1", "role": "web", "kind": "api_base"}], machine)
    assert any(a["id"].startswith("gamble-") for a in actions)


def test_the_cli_accepts_gambles():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/", "--gambles"])
    assert args.gambles is True


def test_the_cli_defaults_to_no_gambles():
    parser = cli._parser()
    args = parser.parse_args(["https://dmz.example/"])
    assert args.gambles is False
