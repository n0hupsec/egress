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
         role="unknown", burst=True, pace=None):''',
    '''def _admit(budget, now, role, burst):
    """Admit with the burst flag when the budget takes it; doubles may not."""
    try:
        return budget.admit(now, role, burst=burst)
    except TypeError:
        return budget.admit(now, role)


def scan(entries, host, budget, clock=None, connect=None, timeout=2.0, confirm=False,
         role="unknown", burst=True, pace=None):''',
    "connect._admit",
)

replace_once(
    p,
    "            admitted, _ = budget.admit(clock(), role, burst=burst)",
    "            admitted, _ = _admit(budget, clock(), role, burst)",
    "connect.scan.admit",
)

print("done")
