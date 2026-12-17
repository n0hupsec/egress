import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")

# 1. Fix the broken import in test_retired_surface.py
p = ROOT / "tests" / "test_retired_surface.py"
text = p.read_text(encoding="utf-8")
old = "from egress import cli, errors, ports"
new = "from egress import cli, errors\nfrom egress.plan import ports"
if new in text:
    print("skip test_retired_surface.import: already patched")
elif old in text:
    p.write_text(text.replace(old, new, 1), encoding="utf-8", newline="")
    print("ok test_retired_surface.import")
else:
    print("FAIL test_retired_surface.import: anchor not found")
    sys.exit(1)

# 2. Remove the three lines from dev/driver.py that the empty-new replace_once skipped
p = ROOT / "dev" / "driver.py"
lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
out = []
i = 0
removed = {"openai": 0, "trace": 0, "forbidden": 0}
while i < len(lines):
    line = lines[i]
    if line == "from openai import OpenAI\n":
        removed["openai"] += 1
        i += 1
        if i < len(lines) and lines[i].strip() == "":
            i += 1
        continue
    if line.strip() == '"TRACE.md",':
        removed["trace"] += 1
        i += 1
        continue
    if line.strip() == "FORBIDDEN_DIRS = ()":
        removed["forbidden"] += 1
        i += 1
        continue
    out.append(line)
    i += 1
p.write_text("".join(out), encoding="utf-8", newline="")
print(f"ok driver.removed openai={removed['openai']} trace={removed['trace']} forbidden={removed['forbidden']}")

print("done")
