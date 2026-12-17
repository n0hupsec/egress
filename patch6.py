import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")
p = ROOT / "egress" / "collect" / "probes" / "connect.py"
text = p.read_text(encoding="utf-8")

old = "budget.admit(clock(), role, burst=burst)"
new = "_admit(budget, clock(), role, burst)"

if new in text:
    print("skip connect.scan.admit: already patched")
elif old in text:
    p.write_text(text.replace(old, new), encoding="utf-8", newline="")
    print("ok connect.scan.admit")
else:
    print("FAIL connect.scan.admit: anchor not found")
    sys.exit(1)

print("done")
