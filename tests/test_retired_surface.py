"""F8.1: retired flags and error classes are gone; the spec keeps the codes."""
from pathlib import Path

import pytest

from egress import cli, errors
from egress.plan import ports
from egress.state import Machine

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "egress" / "data" / "ports_by_role.yaml"


def test_retired_error_classes_are_gone():
    for name in ("E_NOT_ROOT", "E_NO_ROUTE", "E_OBSERVE_WINDOW"):
        assert not hasattr(errors, name)


def test_retired_exit_codes_are_gone():
    for code in ("E_NOT_ROOT", "E_NO_ROUTE", "E_OBSERVE_WINDOW"):
        assert code not in cli.EXIT_CODES


def test_the_spec_still_documents_the_retired_codes():
    spec = (ROOT / "SPEC.md").read_text(encoding="utf-8")
    for code in ("E_NOT_ROOT", "E_NO_ROUTE", "E_OBSERVE_WINDOW"):
        assert code in spec


def test_syn_and_all_flags_are_gone():
    parser = cli._parser()
    for flag in ("--syn", "--all"):
        with pytest.raises(SystemExit):
            parser.parse_args(["https://dmz.example/", flag])


def test_machine_has_no_syn_or_all_ports():
    machine = Machine()
    assert not hasattr(machine, "syn")
    assert not hasattr(machine, "all_ports")


def test_ports_build_has_no_syn_or_all_ports():
    with pytest.raises(TypeError):
        ports.build(DATA, "web", syn=True)
    with pytest.raises(TypeError):
        ports.build(DATA, "web", all_ports=True)
