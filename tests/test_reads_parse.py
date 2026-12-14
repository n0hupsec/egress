"""Parsers of the OBSERVE_HOST reads, one test per reading plus garbage."""
import pathlib

import pytest

from egress.collect.reads import parsers

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_id_parses_uid_user_and_gid():
    identity = parsers.parse_id(_fixture("reads_id.txt"))
    assert identity.uid == 1000
    assert identity.user == "auditor"
    assert identity.gid == 1000


def test_routes_decode_little_endian_addresses():
    routes = parsers.parse_routes(_fixture("reads_route.txt"))
    assert routes[0].destination == "0.0.0.0"
    assert routes[0].gateway == "192.168.2.1"
    assert routes[0].flags == 0x3
    assert routes[1].destination == "192.168.1.0"


def test_ifaces_mark_the_up_flag():
    ifaces = parsers.parse_ifaces(_fixture("reads_ifaces.txt"))
    assert [i.name for i in ifaces] == ["lo", "eth0"]
    assert ifaces[1].up is True
    assert ifaces[1].mtu == 1500


def test_neigh_skips_the_zero_mac():
    neighbours = parsers.parse_neigh(_fixture("reads_arp.txt"))
    assert [n.ip for n in neighbours] == ["10.0.0.5", "10.0.0.6"]
    assert neighbours[0].mac == "aa:bb:cc:dd:ee:01"


def test_sockets_decode_proto_addresses_and_ports():
    sockets = parsers.parse_sockets(_fixture("reads_tcp.txt"))
    assert sockets[0].proto == "tcp"
    assert sockets[0].local == "127.0.0.1"
    assert sockets[0].local_port == 8080
    assert sockets[1].remote == "192.168.0.1"
    assert sockets[2].proto == "udp"
    assert sockets[2].local_port == 53


def test_resolv_splits_nameservers_search_and_options():
    resolv = parsers.parse_resolv(_fixture("reads_resolv.txt"))
    assert resolv.nameservers == ("10.0.0.2", "10.0.0.3")
    assert resolv.search == ("corp.example", "lan")
    assert resolv.options == ("edns0",)


def test_mounts_keep_device_path_and_type():
    mounts = parsers.parse_mounts(_fixture("reads_mounts.txt"))
    assert mounts[0].path == "/"
    assert mounts[0].fstype == "ext4"


PARSERS = sorted(name for name in vars(parsers) if name.startswith("parse_"))


@pytest.mark.parametrize("name", PARSERS)
def test_every_parser_rejects_garbage(name):
    with pytest.raises(ValueError):
        getattr(parsers, name)("not a reading")

def test_an_empty_arp_table_is_zero_neighbours_not_garbage():
    from egress.collect.reads.parsers import parse_neigh
    header = "IP address       HW type     Flags       HW address            Mask     Device\n"
    assert parse_neigh(header) == ()
    assert parse_neigh("") == ()


def test_a_truncated_arp_row_is_still_garbage():
    from egress.collect.reads.parsers import parse_neigh
    with pytest.raises(ValueError):
        parse_neigh("10.0.0.1 0x1 0x2\n")
