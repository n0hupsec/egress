import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")


def remove_block(path, block, label):
    text = path.read_text(encoding="utf-8")
    if block not in text:
        print(f"skip {label}: not present")
        return
    path.write_text(text.replace(block, "", 1), encoding="utf-8", newline="")
    print(f"ok {label}")


p = ROOT / "egress" / "errors.py"
remove_block(p, '''class E_NOT_ROOT(EgressError):
    code = "E_NOT_ROOT"


class E_NO_ROUTE(EgressError):
    code = "E_NO_ROUTE"


class E_OBSERVE_WINDOW(EgressError):
    code = "E_OBSERVE_WINDOW"


''', "errors.retired")

p = ROOT / "egress" / "cli.py"
remove_block(p, '''    "E_NOT_ROOT": 3,
    "E_NO_ROUTE": 4,
''', "cli.exit_codes.1")
remove_block(p, '''    "E_OBSERVE_WINDOW": 8,
''', "cli.exit_codes.2")
remove_block(p, '''    parser.add_argument("--all", action="store_true", help="rank every subdomain, not only 20")
    parser.add_argument("--syn", action="store_true", help="label the plan as SYN; no raw packet is emitted")
''', "cli.flags")

p = ROOT / "egress" / "state.py"
remove_block(p, '''        self.syn = syn
        self.all_ports = all_ports
''', "state.attrs")

print("done")
