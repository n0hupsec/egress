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


# 1. header.py: two new fields and their values.
p = ROOT / "egress" / "report" / "header.py"

replace_once(
    p,
    '''FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "forensic",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version", "schema", "exposure",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)''',
    '''FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "spent",
    "forensic",
    "blocked",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version", "schema", "exposure",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)''',
    "header.FIELDS",
)

replace_once(
    p,
    '''        "packets": packets,
        "budget": budget_total,
        "forensic": forensic(directed, budget_total),''',
    '''        "packets": packets,
        "budget": budget_total,
        "spent": int(getattr(machine, "spent", 0) or 0),
        "forensic": forensic(directed, budget_total),
        "blocked": "yes" if getattr(machine, "blocked", False) else None,''',
    "header.build_header",
)

# 2. test_header.py: expected fields, machine, renamed test, fixed lie.
p = ROOT / "tests" / "test_header.py"

replace_once(
    p,
    '''EXPECTED_FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "forensic",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version",
    "schema",
    "exposure",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)''',
    '''EXPECTED_FIELDS = (
    "target",
    "ip",
    "profile",
    "noise",
    "client",
    "packets",
    "budget",
    "spent",
    "forensic",
    "blocked",
    "requests_passive",
    "requests_directed",
    "hosts_contacted",
    "footprint",
    "version",
    "schema",
    "exposure",
    "honeypot",
    "timestamp",
    "engagement",
    "warnings",
)''',
    "test_header.EXPECTED_FIELDS",
)

replace_once(
    p,
    '''class Machine:
    def __init__(self, packets=10, budget=100, directed=0, ports=0):
        self.profile = "closed"
        self.packets = packets
        self.budget = budget
        self.requests_directed = directed
        self.port_packets = ports

    def clock(self):
        return STAMP''',
    '''class Machine:
    def __init__(self, packets=10, budget=100, directed=0, ports=0, spent=0, blocked=False):
        self.profile = "closed"
        self.packets = packets
        self.budget = budget
        self.requests_directed = directed
        self.port_packets = ports
        self.spent = spent
        self.blocked = blocked

    def clock(self):
        return STAMP''',
    "test_header.Machine",
)

replace_once(
    p,
    '''def test_the_eighteen_fields_are_exactly_these_in_order():
    assert FIELDS == EXPECTED_FIELDS


def test_the_budget_is_not_published():
    # The reader cannot act on a ceiling they never declared; only the band remains.
    assert "budget_total" not in header()
    assert "budget_used" not in header()''',
    '''def test_the_twentyone_fields_are_exactly_these_in_order():
    assert FIELDS == EXPECTED_FIELDS


def test_the_budget_and_the_spent_packets_are_published():
    out = header(machine=Machine(budget=30, spent=4))
    assert out["budget"] == 30
    assert out["spent"] == 4


def test_spent_comes_from_the_machine():
    assert header(machine=Machine(spent=7))["spent"] == 7


def test_blocked_is_empty_by_default():
    assert not header()["blocked"]


def test_blocked_is_yes_when_the_target_blocked():
    assert header(machine=Machine(blocked=True))["blocked"] == "yes"''',
    "test_header.fields_tests",
)

# 3. SPEC.md §24 and the hash.
spec = ROOT / "SPEC.md"
text = spec.read_text(encoding="utf-8-sig")

old1 = "emitted packets and the budget the estimate is measured against, the forensic trail estimate of the directed"
new1 = "emitted packets, the budget the estimate is measured against and the packets actually spent, the forensic trail estimate of the directed"
if new1 in text:
    print("skip spec §24.1: already patched")
elif old1 in text:
    text = text.replace(old1, new1, 1)
    print("ok spec §24.1")
else:
    print("FAIL spec §24.1: anchor not found")
    sys.exit(1)

old2 = "phase, the exposure verdict"
new2 = "phase, whether the target blocked the run, the exposure verdict"
if new2 in text:
    print("skip spec §24.2: already patched")
elif old2 in text:
    text = text.replace(old2, new2, 1)
    print("ok spec §24.2")
else:
    print("FAIL spec §24.2: anchor not found")
    sys.exit(1)

normalized = text.replace("\r", "").replace("\ufeff", "")
normalized = re.sub(r"(?m)^hash:.*$", "hash:", normalized)
digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

text = re.sub(r"(?m)^hash:.*$", f"hash: {digest}", text, count=1)
spec.write_text(text, encoding="utf-8", newline="")
(ROOT / "SPEC.sha256").write_text(digest + "\n", encoding="utf-8", newline="")
print("ok spec hash", digest)

check = spec.read_text(encoding="utf-8-sig")
check = check.replace("\r", "").replace("\ufeff", "")
check = re.sub(r"(?m)^hash:.*$", "hash:", check)
got = hashlib.sha256(check.encode("utf-8")).hexdigest()
want = (ROOT / "SPEC.sha256").read_text(encoding="utf-8").strip().split()[0]
if got != want:
    print("FAIL hash verification", got, want)
    sys.exit(1)
print("ok hash verification")

print("done")
