import hashlib
import re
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


p = ROOT / "egress" / "errors.py"
replace_once(p, '''class E_NOT_ROOT(EgressError):
    code = "E_NOT_ROOT"


class E_NO_ROUTE(EgressError):
    code = "E_NO_ROUTE"


class E_OBSERVE_WINDOW(EgressError):
    code = "E_OBSERVE_WINDOW"


''', "", "errors.retired")

p = ROOT / "egress" / "cli.py"
replace_once(p, '''    "E_NOT_ROOT": 3,
    "E_NO_ROUTE": 4,
''', "", "cli.exit_codes.1")
replace_once(p, '''    "E_OBSERVE_WINDOW": 8,
''', "", "cli.exit_codes.2")
replace_once(p, '''    parser.add_argument("--all", action="store_true", help="rank every subdomain, not only 20")
    parser.add_argument("--syn", action="store_true", help="label the plan as SYN; no raw packet is emitted")
''', "", "cli.flags")
replace_once(p, '''            budget=10 if args.budget is None else args.budget,
            syn=args.syn,
            all_ports=args.all,
        )''', '''            budget=10 if args.budget is None else args.budget,
        )''', "cli.machine")

p = ROOT / "egress" / "state.py"
replace_once(p, '''    def __init__(self, *, confirm=False, force=False, budget=10, clock=None,
                 iface="", syn=False, all_ports=False):''', '''    def __init__(self, *, confirm=False, force=False, budget=10, clock=None,
                 iface=""):''', "state.signature")
replace_once(p, '''        self.syn = syn
        self.all_ports = all_ports
''', "", "state.attrs")

p = ROOT / "egress" / "app.py"
replace_once(p, '''        confirm=machine.confirm,
        syn=getattr(machine, "syn", False),
        all_ports=getattr(machine, "all_ports", False),
    )''', '''        confirm=machine.confirm,
    )''', "app.actions")

p = ROOT / "egress" / "plan" / "ports.py"
replace_once(p, '''def load_role(path, role, all_ports=False):''', '''def load_role(path, role):''', "ports.load_role.sig")
replace_once(p, '''    if role == UNKNOWN_ROLE and not all_ports:
        return ports[:UNKNOWN_COUNT]''', '''    if role == UNKNOWN_ROLE:
        return ports[:UNKNOWN_COUNT]''', "ports.load_role.cap")
replace_once(p, '''def build(path, role, *, open_ports=(), confirm=False, syn=False, all_ports=False):
    entries = order(load_role(path, role, all_ports), open_ports)
    if not confirm:
        entries = tuple(entry for entry in entries if entry.proto != "udp")
    return PortPlan(entries, "syn" if syn else "connect")''', '''def build(path, role, *, open_ports=(), confirm=False):
    entries = order(load_role(path, role), open_ports)
    if not confirm:
        entries = tuple(entry for entry in entries if entry.proto != "udp")
    return PortPlan(entries, "connect")''', "ports.build")

p = ROOT / "tests" / "test_ports.py"
replace_once(p, '''def test_syn_method_is_marked():
    assert ports.build(DATA, "web").method == "connect"
    assert ports.build(DATA, "web", syn=True).method == "syn"''', '''def test_the_method_is_connect():
    assert ports.build(DATA, "web").method == "connect"''', "test_ports.syn")
replace_once(p, '''def test_all_ports_lifts_the_unknown_cap():
    full = ports.load_roles(DATA)["unknown"]
    capped = ports.load_role(DATA, "nope")
    lifted = ports.load_role(DATA, "nope", all_ports=True)
    assert lifted == full
    assert len(capped) == min(len(full), ports.UNKNOWN_COUNT)''', '''def test_unknown_role_is_capped_at_six():
    full = ports.load_roles(DATA)["unknown"]
    capped = ports.load_role(DATA, "nope")
    assert len(capped) == min(len(full), ports.UNKNOWN_COUNT)''', "test_ports.all")

p = ROOT / "tests" / "test_guards.py"
replace_once(p, '''    "clock", "confirm", "force", "budget", "spent", "admitted", "syn", "all_ports", "open_ports", "packets", "state", "report", "iface",''', '''    "clock", "confirm", "force", "budget", "spent", "admitted", "open_ports", "packets", "state", "report", "iface",''', "test_guards.attrs")

spec = ROOT / "SPEC.md"
text = spec.read_text(encoding="utf-8-sig")
old = "20 on screen, --all for the rest."
if old in text:
    text = text.replace(old, "20 on screen.", 1)
    print("ok spec §7")
old = "Role unknown => 6 ports. By\ndefault --connect; --syn only under pressure and marked."
if old in text:
    text = text.replace(old, "Role unknown => 6 ports. The method is always connect.", 1)
    print("ok spec §13")
normalized = text.replace("\r", "").replace("\ufeff", "")
normalized = re.sub(r"(?m)^hash:.*$", "hash:", normalized)
digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
text = re.sub(r"(?m)^hash:.*$", f"hash: {digest}", text, count=1)
spec.write_text(text, encoding="utf-8", newline="")
(ROOT / "SPEC.sha256").write_text(digest + "\n", encoding="utf-8", newline="")
print("ok spec hash", digest)
print("done")
