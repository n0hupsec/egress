"""Doctor: runtime prerequisites and degradation matrix (SPEC §5, §25; ticket 07c).

Checks root, usable interface, default route, gau, waybackurls, curl_cffi,
cryptography, the artifact directory permissions and DNS resolution of the
target. One line per check, no colour off a TTY, no network beyond the DNS
resolution itself.

Exit: 0 everything present, 1 something degrading is missing, 2 something
essential is missing.
"""
import os
import shutil
import socket
import stat
import subprocess
import sys
from typing import NamedTuple

EXIT_OK = 0
EXIT_DEGRADED = 1
EXIT_MISSING = 2

GREEN = "\x1b[32m"
RED = "\x1b[31m"
YELLOW = "\x1b[33m"
RESET = "\x1b[0m"

ARTIFACTS_ENV = "EGRESS_ARTIFACTS"
ARTIFACTS_DEFAULT = "artifacts"
_ROUTE_PATH = "/proc/net/route"


class Check(NamedTuple):
    name: str
    essential: bool
    run: object
    loss: str


def _check_root(target=None):
    if not hasattr(os, "geteuid"):
        return True, "no euid on this platform, root not enforced"
    euid = os.geteuid()
    if euid == 0:
        return True, f"euid {euid}"
    return False, f"euid {euid}, run as root"


def _check_iface(target=None):
    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError as exc:
        return False, f"cannot list interfaces: {exc}"
    if not names:
        return False, "no interface"
    from egress import guards

    usable = guards._real_iface()
    if not usable:
        return False, f"only loopback among {len(names)} interfaces"
    return True, f"{usable} of {len(names)} interfaces"


def _check_route(target=None):
    if not os.path.exists(_ROUTE_PATH):
        return True, f"no {_ROUTE_PATH}, route not checked"
    try:
        with open(_ROUTE_PATH, encoding="ascii") as handle:
            rows = handle.read().splitlines()[1:]
    except OSError as exc:
        return False, f"cannot read {_ROUTE_PATH}: {exc}"
    for row in rows:
        cols = row.split()
        if len(cols) > 1 and cols[1] == "00000000":
            return True, f"default via {cols[0]}"
    return False, "no default route"


def _version(name):
    try:
        proc = subprocess.run(
            [name, "--version"], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    lines = (proc.stdout or proc.stderr or "").strip().splitlines()
    return lines[0].strip() if lines else ""


BINARY_DIRS = (
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin",
    "/sbin", "/bin", "/root/go/bin",
)


def _binary(name):
    search = os.pathsep.join(
        [os.environ.get("PATH", "")] + list(BINARY_DIRS)
    )
    path = shutil.which(name, path=search)
    if not path:
        return False, "not found in PATH"
    version = _version(name)
    return True, path + (f" ({version})" if version else "")


def _module(name):
    """A declared dependency: absent means a broken install, not an optional feature."""
    try:
        from importlib import util as importlib_util

        found = importlib_util.find_spec(name) is not None
    except (ImportError, ValueError):
        found = False
    return found, (f"{name} importable" if found else f"{name} missing")


def _check_curl_cffi(target=None):
    return _module("curl_cffi")


def _check_cryptography(target=None):
    return _module("cryptography")


def _check_gau(target=None):
    return _binary("gau")


def _check_waybackurls(target=None):
    return _binary("waybackurls")


def _artifacts_dir():
    return os.environ.get(ARTIFACTS_ENV) or ARTIFACTS_DEFAULT


def _check_artifacts(target=None):
    path = _artifacts_dir()
    if not os.path.isdir(path):
        return False, f"{path} missing"
    if not os.access(path, os.W_OK):
        return False, f"{path} not writable"
    if os.name == "nt":
        return True, path
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o750 != 0o750:
        return False, f"{path} mode {mode:o}, want 0750"
    return True, f"{path} mode {mode:o}"


def _host(target):
    rest = target.split("://", 1)[-1]
    return rest.split("/", 1)[0].split(":", 1)[0]


def _check_dns(target=None):
    if not target:
        return True, "no target given, skipped"
    host = _host(target)
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        return False, f"{host}: {exc}"
    addrs = sorted({info[4][0] for info in infos})
    return True, f"{host} -> {', '.join(addrs[:3])}"


def _checks(target=None):
    """Built per call so tests can patch the individual checks."""
    return [
        Check("root", True, _check_root,
              "without root: no full OBSERVE_HOST, no SO_BINDTODEVICE and no UDP"),
        Check("iface", True, _check_iface,
              "without iface: no CLASSIFY by second interface and no forced route"),
        Check("route", True, _check_route,
              "without default route: no egress, RESOLVE stays passive"),
        Check("gau", False, _check_gau, "recon_ext degraded to DNS and Wayback"),
        Check("waybackurls", False, _check_waybackurls,
              "recon_ext degraded to gau and DNS"),
        Check("curl_cffi", True, _check_curl_cffi,
              "without curl_cffi: no browser TLS or HTTP/2, the stdlib client leaves a Python fingerprint"),
        Check("cryptography", True, _check_cryptography,
              "without cryptography: the certificate SANs are never read"),
        Check("artifacts", True, _check_artifacts,
              "without artifacts: no HTML/JS cache, ANALYZE stays at zero"),
        Check("dns", True, _check_dns,
              "without target DNS: no RESOLVE, cache only"),
    ]


def _mark(ok, essential, color):
    if ok:
        return f"{GREEN}ok{RESET}" if color else "ok"
    if essential:
        return f"{RED}MISSING{RESET}" if color else "MISSING"
    return f"{YELLOW}DEGRADED{RESET}" if color else "DEGRADED"


def main(argv=None, out=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    out = sys.stdout if out is None else out
    color = out.isatty() and "--no-color" not in argv
    args = [arg for arg in argv if arg != "--no-color"]
    target = args[0] if args else None

    results = [(check, *check.run(target)) for check in _checks(target)]

    missing = degraded = 0
    for check, ok, detail in results:
        out.write(f"{_mark(ok, check.essential, color)} {check.name}: {detail}\n")
        if not ok:
            if check.essential:
                missing += 1
            else:
                degraded += 1

    out.write("\ndegradation matrix\n")
    for check, ok, _ in results:
        out.write(f"{'  ' if ok else '! '}{check.name}: {check.loss}\n")

    if missing:
        out.write(f"\n{len(results)} checks, {missing} essential missing\n")
        return EXIT_MISSING
    if degraded:
        out.write(f"\n{len(results)} checks, {degraded} degraded\n")
        return EXIT_DEGRADED
    out.write(f"\n{len(results)} checks, nothing missing\n")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
