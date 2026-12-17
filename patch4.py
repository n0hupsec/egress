import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")


def replace_once(path, old, new, label):
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"skip {label}: already patched")
        return
    if old not in text:
        print(f"FAIL {label}: anchor not found")
        sys.exit(1)
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="")
    print(f"ok {label}")


p = ROOT / "egress" / "collect" / "probes" / "connect.py"

replace_once(
    p,
    '''def scan(entries, host, budget, clock=None, connect=None, timeout=2.0, confirm=False,
         role="unknown"):
    clock = clock or (lambda: 0)
    injected = connect
    results = []
    observations = []
    for entry in entries:
        if entry.proto == "udp" and not confirm:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        admitted, _ = budget.admit(clock(), role)''',
    '''def scan(entries, host, budget, clock=None, connect=None, timeout=2.0, confirm=False,
         role="unknown", burst=True, pace=None):
    clock = clock or (lambda: 0)
    injected = connect
    results = []
    observations = []
    for entry in entries:
        if entry.proto == "udp" and not confirm:
            results.append(ProbeResult(entry.port, entry.proto, "skipped", 0, False))
            continue
        if pace is not None:
            pace()
        admitted, _ = budget.admit(clock(), role, burst=burst)''',
    "connect.scan",
)

p = ROOT / "egress" / "app.py"

text = p.read_text(encoding="utf-8")
old = "from concurrent.futures import ThreadPoolExecutor\n"
if old in text:
    text = text.replace(old, "", 1)
    p.write_text(text, encoding="utf-8", newline="")
    print("ok app.import.ThreadPoolExecutor")
else:
    print("skip app.import.ThreadPoolExecutor: already patched")

replace_once(
    p,
    '''POSTURE_BUDGET = 2
SCAN_WORKERS = 4
SCAN_WINDOW = (0.02, 0.08)''',
    '''POSTURE_BUDGET = 2''',
    "app.constants",
)

replace_once(
    p,
    '''def _scan_ports(machine, ip, degraded, honeypot):
    """The explicit surface sweep: own list, own budget, three states."""
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())
    if not role_ports:
        degraded.append("scanports: no dmz list")
        return
    entries = [
        ports.PortEntry(port=port, cost=1, klass=ports.klass(port), proto=ports.proto(port))
        for port in role_ports
    ]
    timeout = float(getattr(machine, "scan_timeout", 2.0))
    targets = [port for port in role_ports if ports.proto(port) == "tcp"]
    skipped = len(role_ports) - len(targets)

    def probe(port):
        return port, probe_connect.status(ip, port, timeout)

    window = getattr(machine, "jitter", 0)
    high = window[1] if isinstance(window, (tuple, list)) else window
    gap = SCAN_WINDOW if high and float(high) > 0 else (0.0, 0.0)
    with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
        futures = []
        for port in targets:
            pace.wait(gap)
            futures.append(pool.submit(probe, port))
        results = [future.result() for future in futures]
    opened = sorted(port for port, state in results if state == "open")
    filtered = [port for port, state in results if state == "filtered"]
    closed = [port for port, state in results if state == "closed"]
    machine.port_packets = getattr(machine, "port_packets", 0) + len(results)
    machine.spent = getattr(machine, "spent", 0) + len(results)
    if getattr(machine, "admitted", None) is not None:
        machine.admitted = int(machine.admitted) + len(results)
    if opened:
        machine.open_ports = tuple(
            sorted(set(getattr(machine, "open_ports", ())) | set(opened))
        )
    detail = f"scanports: {len(entries)} scanned, {len(opened)} open"
    if opened:
        detail += " (" + ", ".join(str(port) for port in opened) + ")"
    detail += f", {len(filtered)} filtered, {len(closed)} closed, {skipped} udp skipped"
    degraded.append(detail)''',
    '''def _scan_ports(machine, ip, degraded, honeypot, budget=None):
    """The explicit surface sweep: the dmz list, inside the run's budget."""
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())
    if not role_ports:
        degraded.append("scanports: no dmz list")
        return
    entries = [
        ports.PortEntry(port=port, cost=1, klass=ports.klass(port), proto=ports.proto(port))
        for port in role_ports
    ]
    timeout = float(getattr(machine, "scan_timeout", 2.0))
    if budget is None:
        profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
        budget = Budget(
            profile,
            confirm=machine.confirm,
            hard_cap=_hard_cap(machine),
            honeypot=getattr(honeypot, "level", "unknown"),
        )
    rate = float(getattr(machine, "scan_rate", 4.0) or 4.0)
    gap = 1.0 / rate if rate > 0 else 0.0
    window = getattr(machine, "jitter", 0)
    high = window[1] if isinstance(window, (tuple, list)) else window
    pace_fn = (
        (lambda: pace.wait((gap * 0.5, gap * 1.5)))
        if (high and float(high) > 0 and gap > 0)
        else None
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm,
        role="dmz", timeout=timeout, burst=False, pace=pace_fn,
    )
    opened = sorted(result.port for result in results if result.status == "open")
    filtered = [result.port for result in results if result.status == "filtered"]
    closed = [result.port for result in results if result.status == "closed"]
    skipped = [result.port for result in results if result.status == "skipped"]
    executed = [result for result in results if result.status != "skipped"]
    machine.port_packets = getattr(machine, "port_packets", 0) + len(executed)
    machine.spent = budget.used
    machine.admitted = budget.used
    if opened:
        machine.open_ports = tuple(
            sorted(set(getattr(machine, "open_ports", ())) | set(opened))
        )
    detail = f"scanports: {len(executed)} scanned, {len(opened)} open"
    if opened:
        detail += " (" + ", ".join(str(port) for port in opened) + ")"
    detail += f", {len(filtered)} filtered, {len(closed)} closed, {len(skipped)} skipped"
    degraded.append(detail)''',
    "app._scan_ports",
)

replace_once(
    p,
    '''    if machine.state == "PROBE" and noise != "quiet":
        _probe(actions, machine, ip, hypotheses, honeypot, url, transport, observations, degraded, recon)
        if getattr(machine, "scanports", False):
            _scan_ports(machine, ip, degraded, honeypot)''',
    '''    if machine.state == "PROBE" and noise != "quiet":
        budget = _probe(actions, machine, ip, hypotheses, honeypot, url, transport, observations, degraded, recon)
        if getattr(machine, "scanports", False):
            _scan_ports(machine, ip, degraded, honeypot, budget=budget)''',
    "app.run.scanports",
)

p = ROOT / "egress" / "cli.py"

replace_once(
    p,
    '''    parser.add_argument(
        "--scanports", action="store_true",
        help="sweep the curated DMZ port list after the main phase",
    )
    parser.add_argument(
        "--scan-timeout", type=float, default=2.0,
        help="seconds per port before calling it filtered, never closed",
    )''',
    '''    parser.add_argument(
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
    )''',
    "cli.scan-rate",
)

replace_once(
    p,
    '''    args = parser.parse_args(argv)
    if args.ca_bundle:''',
    '''    args = parser.parse_args(argv)
    if args.scanports and not args.confirm:
        parser.error("--scanports requires --confirm")
    if args.ca_bundle:''',
    "cli.scanports.confirm",
)

replace_once(
    p,
    '''        machine.scanports = args.scanports
        machine.scan_timeout = args.scan_timeout''',
    '''        machine.scanports = args.scanports
        machine.scan_timeout = args.scan_timeout
        machine.scan_rate = args.scan_rate''',
    "cli.scan_rate.assign",
)

p = ROOT / "lab" / "dmz_demo.sh"
text = p.read_text(encoding="utf-8")
old = "--confirm --budget 6"
new = "--confirm --budget 30"
if old in text:
    text = text.replace(old, new, 1)
    p.write_text(text, encoding="utf-8", newline="")
    print("ok dmz_demo.budget")
else:
    print("skip dmz_demo.budget: already patched")

print("done")
