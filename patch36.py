import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")
p = ROOT / ".gitignore"
lines = p.read_text(encoding="utf-8").splitlines(keepends=True)

kept = [line for line in lines if line.strip() != "verify.ps1"]
if len(kept) == len(lines):
    print("skip gitignore.verify: already removed")
else:
    p.write_text("".join(kept), encoding="utf-8", newline="")
    print("ok gitignore.verify")

print("done")
