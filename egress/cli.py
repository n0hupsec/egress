"""Command line entry point for ticket 07a (SPEC §5.x, §24).

main(argv) -> int. No print: the report is rendered by egress.report.render and
written with a single sys.stdout.write. Errors are one line on stderr with the
stable §5.x exit code. argparse owns usage errors (exit 2) and --help (exit 0).
"""
import argparse
import json
import subprocess
import sys

import egress.app as app
from egress.errors import EgressError
from egress.state import Machine

EXIT_CODES = {
    "E_GENERIC": 1,
    "E_NOT_ROOT": 3,
    "E_NO_ROUTE": 4,
    "E_SELECT_EMPTY": 5,
    "E_NO_REPORT": 6,
    "E_PARTITION": 7,
    "E_OBSERVE_WINDOW": 8,
    "E_PANIC": 1,
}


SHELL_TIMEOUT_S = 20


def _shell(argv):
    """Run a local command and return its stdout; a missing binary is empty."""
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=SHELL_TIMEOUT_S
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout or ""


def _tool_runner():
    """gau and waybackurls are invoked by CLI, never bundled (SPEC 25)."""
    return lambda name, domain: _shell([name, domain])


def _http_url(value):
    if not value.startswith(("http://", "https://")):
        raise argparse.ArgumentTypeError("URL must start with http:// or https://")
    return value


def _budget(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("budget must be an integer") from None
    if number < 0:
        raise argparse.ArgumentTypeError("budget must be zero or more")
    return number


def _jitter(text):
    """lognormal:M,S is the default model; A-B is an explicit window; S is zero to S."""
    raw = str(text).strip()
    if raw.lower().startswith("lognormal:"):
        body = raw.split(":", 1)[1]
        median, _, sigma = body.partition(",")
        return ("lognormal", float(median), float(sigma or 0.9))
    if "-" in raw:
        low, _, high = raw.partition("-")
        return (float(low or 0), float(high))
    return (0.0, float(raw))


def _parser():
    parser = argparse.ArgumentParser(
        prog="egress",
        description="Black-box DMZ egress hypothesis reporter.",
    )
    parser.add_argument("url", type=_http_url, help="target URL")
    parser.add_argument("--confirm", action="store_true", help="enable PROBE")
    parser.add_argument(
        "--gambles", action="store_true",
        help="run the SPEC 14 betting set (/.git/HEAD, /.env, ...); off by default",
    )
    parser.add_argument(
        "--noise", choices=("quiet", "normal"), default="normal",
        help="quiet leaves the run passive: no PROBE at all",
    )
    parser.add_argument("--force", action="store_true", help="allow empty SELECT")
    parser.add_argument("--all", action="store_true", help="rank every subdomain, not only 20")
    parser.add_argument("--syn", action="store_true", help="label the plan as SYN; no raw packet is emitted")
    parser.add_argument(
        "--proxy", default="", help="http(s) proxy URL; empty means direct"
    )
    parser.add_argument("--format", dest="fmt", choices=("md", "json"), default="md")
    parser.add_argument("--no-color", dest="color", action="store_false")
    parser.add_argument("--brief", action="store_true", help="compact report")
    parser.add_argument("--budget", type=_budget, default=None)
    parser.add_argument(
        "--scope", default="", help="hosts, dot-suffixes or CIDRs the engagement allows"
    )
    parser.add_argument(
        "--listen", default="", help="ADDR:PORT to receive the SSRF callback"
    )
    parser.add_argument(
        "--listen-public", default="",
        help="host the target should call back; defaults to the bind address",
    )
    parser.add_argument(
        "--internal", default="", help="ADDR[:PORT] to time from the target"
    )
    parser.add_argument(
        "--scanports", action="store_true",
        help="sweep the curated DMZ port list after the main phase; needs --confirm",
    )
    parser.add_argument(
        "--scan-timeout", type=float, default=2.0,
        help="seconds per port before calling it filtered, never closed",
    )
    parser.add_argument(
        "--scan-rate", type=float, default=4.0,
        help="probes per second during --scanports",
    )
    parser.add_argument(
        "--user-agent", default="",
        help="User-Agent to send; the curl_cffi profile decides by default",
    )
    parser.add_argument("--referer", default="", help="Referer to send with each request")
    parser.add_argument(
        "--language", default="",
        help="Accept-Language to send; the profile decides by default",
    )
    parser.add_argument(
        "--tls-probe", action="store_true",
        help="read the peer certificate with a second handshake; off by default",
    )
    parser.add_argument(
        "--impersonate", default="",
        help="browser wire signature via curl_cffi; the newest Chrome profile is the default",
    )
    parser.add_argument(
        "--ca-bundle", default="",
        help="PEM file with the CA that signs the targets' certificates",
    )
    parser.add_argument(
        "--insecure", action="store_true",
        help="do not verify certificates; the report says so",
    )
    parser.add_argument(
        "--jitter", type=_jitter, default=("lognormal", 0.7, 0.9),
        help="pause before each directed request: lognormal:M,S (default), A-B, or S",
    )
    parser.add_argument(
        "--profile", choices=("cloud", "onprem_ngfw"), default="onprem_ngfw"
    )
    parser.add_argument("--transport", choices=("fake", "real"), default="real")
    parser.add_argument(
        "--no-sources",
        dest="sources",
        action="store_false",
        help="skip crt.sh, Wayback, GitHub, gau and waybackurls",
    )
    parser.add_argument("--ref", "--engagement", dest="ref", default=None)
    return parser


def _one_line(text):
    return " ".join(str(text).splitlines())


def _fail(code, exc, machine=None):
    line = f"{code}: {_one_line(exc)}"
    if machine is not None:
        sent = int(getattr(machine, "packets", 0) or 0)
        asked = int(getattr(machine, "requests_passive", 0) or 0) + int(getattr(machine, "requests_directed", 0) or 0)
        line += f"; {sent} packets, {asked} requests, {len(getattr(machine, 'hosts', ()) or ())} hosts already out"
    sys.stderr.write(line + "\n")
    return EXIT_CODES.get(code, 1)


def _payload(result):
    if result.fmt == "json":
        text = json.dumps(result.data, sort_keys=True)
    else:
        text = result.text or ""
    return text if text.endswith("\n") else text + "\n"


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.scanports and not args.confirm:
        parser.error("--scanports requires --confirm")
    if args.ca_bundle:
        try:
            with open(args.ca_bundle, "rb") as handle:
                handle.read(1)
        except OSError as exc:
            parser.error(f"--ca-bundle {args.ca_bundle!r}: {exc}")
    machine = None
    listener = None
    try:
        machine = Machine(
            confirm=args.confirm,
            force=args.force,
            budget=10 if args.budget is None else args.budget,
            syn=args.syn,
            all_ports=args.all,
        )
        # --profile and --ref are stored only (ticket 07a contract 3). They are
        # configuration, set after construction and therefore outside the panic
        # snapshot: reverting the machine must not drop them.
        machine.profile = args.profile
        machine.budget_given = args.budget is not None
        from egress.plan import scope as scope_mod
        machine.scope = scope_mod.parse(args.scope)
        if args.listen:
            from egress.collect import listener as listener_mod
            host, _, port = args.listen.partition(":")
            listener = listener_mod.Listener(
                host, int(port or 0), args.listen_public
            ).start()
            machine.listener = listener
        machine.internal = args.internal
        machine.scanports = args.scanports
        machine.scan_timeout = args.scan_timeout
        machine.scan_rate = args.scan_rate
        machine.gambles = args.gambles
        machine.jitter = args.jitter if args.transport == "real" else (0.0, 0.0)
        machine.engagement_ref = args.ref
        transport = app.load_transport(
            args.transport,
            iface=machine.iface,
            proxy=args.proxy,
            user_agent=args.user_agent,
            referer=args.referer,
            impersonate=args.impersonate,
            ca_bundle=args.ca_bundle,
            insecure=args.insecure,
            language=args.language,
            tls_probe=args.tls_probe,
        )
        result = app.run(
            args.url,
            machine=machine,
            transport=transport,
            fmt=args.fmt,
            color=args.color,
            brief=args.brief,
            engagement=args.ref,
            sources_transport=transport if args.sources else None,
            executor=_tool_runner() if args.sources else None,
            noise=args.noise,
        )
    except EgressError as exc:
        if machine is None:
            return _fail(exc.code, exc, machine)
        machine.panic()
        return _fail(exc.code, exc, machine)
    except Exception as exc:  # noqa: BLE001 - unclassified errors map to exit 1
        if machine is None:
            return _fail("E_GENERIC", exc, machine)
        machine.panic()
        return _fail("E_PANIC", exc, machine)
    finally:
        if listener is not None:
            listener.stop()

    sys.stdout.write(_payload(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
