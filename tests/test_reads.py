"""Batch framing, degradation and rDNS gating for the OBSERVE_HOST reads."""
import pathlib

import pytest

from egress.collect.reads import batch, frame
from egress.collect.reads.types import Neighbour, ResolvConf

FIXTURES = pathlib.Path(__file__).parent / "fixtures"

BASE = {
    "id": "reads_id.txt",
    "routes": "reads_route.txt",
    "ifaces": "reads_ifaces.txt",
    "neigh": "reads_arp.txt",
    "sockets": "reads_tcp.txt",
    "resolv": "reads_resolv.txt",
    "mounts": "reads_mounts.txt",
}


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def _stream(**overrides):
    parts = []
    for name, filename in BASE.items():
        payload = overrides[name] if name in overrides else _fixture(filename)
        parts.append(frame.frame(name, payload))
    return "".join(parts)


def _neighbour(address):
    return Neighbour(ip=address, mac="aa:bb:cc:dd:ee:ff", iface="eth0", flags="0x2")


# --- framing ----------------------------------------------------------------
def test_payload_with_delimiters_does_not_break_the_frame():
    payload = "@@END:sockets@@\n@@EGRESS:fake@@\nraw text"
    assert list(frame.decode(frame.frame("sockets", payload))) == [("sockets", payload)]


def test_decode_ignores_junk_and_unbalanced_frames():
    text = "noise\n" + frame.frame("id", "kept") + "@@EGRESS:routes@@\nAAAA\n"
    assert list(frame.decode(text)) == [("id", "kept")]


def test_invalid_base64_yields_an_empty_payload():
    text = "@@EGRESS:id@@\n!!!!\n@@END:id@@\n"
    assert list(frame.decode(text)) == [("id", "")]


# --- script -----------------------------------------------------------------
def test_script_carries_every_read_with_root():
    script = batch.build_script()
    for name in batch.READINGS:
        assert f"emit {name}" in script


def test_script_drops_privileged_reads_without_root():
    script = batch.build_script(privileged=False)
    assert "emit sockets" not in script
    assert "emit neigh" not in script
    assert "emit id" in script


def test_identity_is_the_first_read():
    assert batch.READINGS[0] == "id"


# --- batch ------------------------------------------------------------------
def test_transport_receives_the_script():
    seen = {}

    def transport(script):
        seen["script"] = script
        return _stream()

    batch.run(transport)
    assert "emit id" in seen["script"]


def test_a_full_batch_is_complete():
    result = batch.run(lambda script: _stream())
    assert result.complete
    assert result.value("id").user == "auditor"
    assert result.value("sockets")[0].local_port == 8080


def test_missing_frame_degrades_only_that_read():
    text = _stream().replace(frame.frame("routes", _fixture("reads_route.txt")), "")
    result = batch.run(lambda script: text)
    assert result.get("routes").reason == "frame missing"
    assert result.get("id").ok


def test_empty_payload_is_degraded():
    result = batch.run(lambda script: _stream(routes=""))
    entry = result.get("routes")
    assert entry.degraded and "empty" in entry.reason


def test_unparsable_payload_degrades_without_raising():
    result = batch.run(lambda script: _stream(routes="garbage"))
    entry = result.get("routes")
    assert entry.degraded and "unparsable" in entry.reason


def test_without_root_the_privileged_reads_degrade():
    result = batch.run(lambda script: _stream(), privileged=False)
    assert result.get("sockets").reason == "needs root"
    assert result.get("neigh").reason == "needs root"
    assert result.get("id").ok


def test_missing_identity_degrades_the_whole_batch():
    text = _stream().replace(frame.frame("id", _fixture("reads_id.txt")), "")
    result = batch.run(lambda script: text)
    assert result.identity_lost
    assert set(result.degraded) == set(batch.READINGS)


# --- rDNS -------------------------------------------------------------------
def test_private_neighbour_is_resolved():
    resolv = ResolvConf((), ("corp.example",), ())
    out = batch.resolve_neighbours(
        (_neighbour("10.0.0.5"),), resolv, lambda ip: ("db.corp.example", [], [ip])
    )
    assert out[0].name == "db.corp.example"


def test_public_neighbour_is_not_resolved():
    calls = []

    def resolver(ip):
        calls.append(ip)
        return ("dns.google", [], [])

    out = batch.resolve_neighbours((_neighbour("8.8.8.8"),), ResolvConf((), (), ()), resolver)
    assert out[0].name is None
    assert calls == []


def test_search_domain_name_is_resolved():
    resolv = ResolvConf((), ("corp.example",), ())
    out = batch.resolve_neighbours(
        (_neighbour("db.corp.example"),), resolv, lambda ip: ("db.corp.example", [], [])
    )
    assert out[0].name == "db.corp.example"


def test_failed_lookup_leaves_no_name():
    def boom(ip):
        raise OSError("nx")

    out = batch.resolve_neighbours((_neighbour("10.0.0.5"),), None, boom)
    assert out[0].name is None


def test_link_local_neighbour_is_resolved():
    out = batch.resolve_neighbours(
        (_neighbour("169.254.10.10"),), None, lambda ip: ("ll.local", [], [])
    )
    assert out[0].name == "ll.local"