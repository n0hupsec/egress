"""Ticket 07c - doctor, binaries, interface and degradation. Run: python -m pytest

Every check is patched, so no test touches the network, root or the real PATH.
"""
import io
import os

import pytest

import egress.doctor as doctor

TARGET = "https://dmz.example"

ROWS = {
    "_check_root": "without root: no full OBSERVE_HOST, no SO_BINDTODEVICE and no UDP",
    "_check_iface": "without iface: no CLASSIFY by second interface and no forced route",
    "_check_route": "without default route: no egress, RESOLVE stays passive",
    "_check_gau": "recon_ext degraded to DNS and Wayback",
    "_check_waybackurls": "recon_ext degraded to gau and DNS",
    "_check_curl_cffi": "without JA3, p loses the fingerprint",
    "_check_artifacts": "without artifacts: no HTML/JS cache, ANALYZE stays at zero",
    "_check_dns": "without target DNS: no RESOLVE, cache only",
}


class _Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def all_ok(monkeypatch):
    for name in ROWS:
        monkeypatch.setattr(doctor, name, lambda target=None: (True, "ok"))


def _run(argv=()):
    out = io.StringIO()
    return doctor.main(list(argv), out=out), out.getvalue()


# --- acceptance 1: everything present, exit 0, full matrix -------------------
def test_all_present_exits_0_with_full_matrix(all_ok):
    code, out = _run([TARGET])
    assert code == doctor.EXIT_OK
    assert "nothing missing" in out
    for row in ROWS.values():
        assert row in out


def test_one_line_per_check(all_ok):
    _, out = _run()
    section = out.split("\ndegradation matrix", 1)[0].strip().splitlines()
    assert len(section) == len(ROWS)


# --- acceptance 2: no root is essential --------------------------------------
def test_missing_root_exits_2_and_marks_the_line(all_ok, monkeypatch):
    monkeypatch.setattr(doctor, "_check_root", lambda target=None: (False, "euid 1000"))
    code, out = _run()
    assert code == doctor.EXIT_MISSING
    assert "MISSING root:" in out
    assert "! root:" in out


def test_essential_beats_degraded(all_ok, monkeypatch):
    monkeypatch.setattr(doctor, "_check_root", lambda target=None: (False, "x"))
    monkeypatch.setattr(doctor, "_check_gau", lambda target=None: (False, "x"))
    code, _ = _run()
    assert code == doctor.EXIT_MISSING


def test_essential_and_degraded_flags():
    checks = doctor._checks(None)
    essential = {c.name for c in checks if c.essential}
    assert essential == {"root", "iface", "route", "artifacts", "dns"}


# --- acceptance 3/4: binaries degrade ---------------------------------------
def test_missing_gau_exits_1(all_ok, monkeypatch):
    monkeypatch.setattr(doctor, "_check_gau", lambda target=None: (False, "x"))
    code, out = _run()
    assert code == doctor.EXIT_DEGRADED
    assert "recon_ext degraded to DNS and Wayback" in out


def test_missing_curl_cffi_exits_1(all_ok, monkeypatch):
    monkeypatch.setattr(doctor, "_check_curl_cffi", lambda target=None: (False, "x"))
    code, out = _run()
    assert code == doctor.EXIT_DEGRADED
    assert "without JA3, p loses the fingerprint" in out


# --- acceptance 5: every matrix line has its test ----------------------------
@pytest.mark.parametrize("name", sorted(ROWS))
def test_each_matrix_line_has_its_row(all_ok, monkeypatch, name):
    monkeypatch.setattr(doctor, name, lambda target=None: (False, "x"))
    _, out = _run()
    assert ROWS[name] in out


# --- colour only on a TTY ----------------------------------------------------
def test_colour_only_on_tty(all_ok):
    out = _Tty()
    doctor.main([], out=out)
    assert "\x1b[" in out.getvalue()


def test_no_colour_flag_on_tty(all_ok):
    out = _Tty()
    doctor.main(["--no-color"], out=out)
    assert "\x1b[" not in out.getvalue()


def test_no_colour_off_tty(all_ok):
    _, out = _run()
    assert "\x1b[" not in out


# --- individual checks -------------------------------------------------------
def test_binary_present(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda n, path=None: f"/usr/bin/{n}")
    monkeypatch.setattr(doctor, "_version", lambda n: "1.2.3")
    ok, detail = doctor._check_gau()
    assert ok and "1.2.3" in detail


def test_binary_missing(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda n, path=None: None)
    ok, detail = doctor._check_gau()
    assert not ok and "PATH" in detail


def test_curl_cffi_missing(monkeypatch):
    monkeypatch.setattr(doctor.importlib.util, "find_spec", lambda n, path=None: None)
    ok, detail = doctor._check_curl_cffi()
    assert not ok and "not importable" in detail


def test_iface_present(monkeypatch):
    monkeypatch.setattr(doctor.socket, "if_nameindex", lambda: [(1, "eth0")])
    ok, detail = doctor._check_iface()
    assert ok and "eth0" in detail


def test_iface_missing(monkeypatch):
    monkeypatch.setattr(doctor.socket, "if_nameindex", lambda: [])
    ok, _ = doctor._check_iface()
    assert not ok


def test_route_present(monkeypatch, tmp_path):
    path = tmp_path / "route"
    path.write_text("Iface\tDest\tGw\neth0\t00000000\t0102A8C0\n", encoding="ascii")
    monkeypatch.setattr(doctor, "_ROUTE_PATH", str(path))
    ok, detail = doctor._check_route()
    assert ok and "eth0" in detail


def test_route_missing(monkeypatch, tmp_path):
    path = tmp_path / "route"
    path.write_text("Iface\tDest\tGw\neth0\t0001A8C0\t00000000\n", encoding="ascii")
    monkeypatch.setattr(doctor, "_ROUTE_PATH", str(path))
    ok, detail = doctor._check_route()
    assert not ok and "no default route" in detail


def test_root_without_euid(monkeypatch):
    monkeypatch.delattr(doctor.os, "geteuid", raising=False)
    ok, detail = doctor._check_root()
    assert ok and "not enforced" in detail


def test_artifacts_ok(monkeypatch, tmp_path):
    monkeypatch.setenv(doctor.ARTIFACTS_ENV, str(tmp_path))
    if os.name != "nt":
        tmp_path.chmod(0o750)
    ok, _ = doctor._check_artifacts()
    assert ok


def test_artifacts_missing(monkeypatch, tmp_path):
    monkeypatch.setenv(doctor.ARTIFACTS_ENV, str(tmp_path / "nope"))
    ok, detail = doctor._check_artifacts()
    assert ok and "created" in detail


@pytest.mark.skipif(os.name == "nt", reason="mode bits are synthetic on Windows")
def test_artifacts_wrong_mode(monkeypatch, tmp_path):
    monkeypatch.setenv(doctor.ARTIFACTS_ENV, str(tmp_path))
    tmp_path.chmod(0o700)
    ok, detail = doctor._check_artifacts()
    assert not ok and "want 0750" in detail


@pytest.mark.parametrize("value,host", [
    ("https://dmz.example/a/b", "dmz.example"),
    ("http://10.0.0.5:8080/x", "10.0.0.5"),
    ("dmz.example", "dmz.example"),
])
def test_host_extraction(value, host):
    assert doctor._host(value) == host


def test_dns_resolves(monkeypatch):
    monkeypatch.setattr(
        doctor.socket, "getaddrinfo",
        lambda h, p: [(2, 1, 6, "", ("203.0.113.10", 0))],
    )
    ok, detail = doctor._check_dns(TARGET)
    assert ok and "203.0.113.10" in detail


def test_dns_failure(monkeypatch):
    def boom(host, port):
        raise OSError("no name")

    monkeypatch.setattr(doctor.socket, "getaddrinfo", boom)
    ok, detail = doctor._check_dns(TARGET)
    assert not ok and "no name" in detail


def test_dns_skipped_without_target():
    ok, detail = doctor._check_dns(None)
    assert ok and "skipped" in detail
def test_iface_names_the_usable_interface(monkeypatch):
    import socket

    from egress import doctor, guards

    monkeypatch.setattr(
        socket, "if_nameindex", lambda: [(index, f"eth{index}") for index in range(8)]
    )
    monkeypatch.setattr(guards, "_real_iface", lambda: "eth0")
    ok, detail = doctor._check_iface()
    assert ok
    assert detail.startswith("eth0")


def test_only_loopback_is_missing(monkeypatch):
    import socket

    from egress import doctor, guards

    monkeypatch.setattr(socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(guards, "_real_iface", lambda: None)
    ok, detail = doctor._check_iface()
    assert ok is False
    assert "loopback" in detail


def test_artifacts_dir_is_created(monkeypatch, tmp_path):
    import os

    from egress import doctor

    target = tmp_path / "artifacts"
    monkeypatch.setenv(doctor.ARTIFACTS_ENV, str(target))
    ok, detail = doctor._check_artifacts()
    assert ok is True
    assert target.is_dir()
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o750


def test_the_standard_directories_are_searched_without_a_path(monkeypatch):
    seen = {}

    def fake_which(name, path=None):
        seen["path"] = path
        return None

    monkeypatch.setattr("egress.doctor.shutil.which", fake_which)
    monkeypatch.setenv("PATH", "")
    doctor._binary("gau")
    assert "/usr/local/bin" in seen["path"]
