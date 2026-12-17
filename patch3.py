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


p = ROOT / "egress" / "app.py"

replace_once(
    p,
    '''def _fetch(transport, url, follow=True):
    """Call with follow when the transport takes it; doubles may not."""
    if follow:
        return transport(url)
    try:
        return transport(url, follow=False)
    except TypeError:
        return transport(url)''',
    '''def _fetch(transport, url, follow=True):
    """Call with follow when the transport takes it; doubles may not."""
    if follow:
        return transport(url)
    try:
        return transport(url, follow=False)
    except TypeError:
        return transport(url)


def _admit(budget, now, role):
    """Admit without the burst gate; a fake budget may not take the flag."""
    try:
        return budget.admit(now, role, burst=False)
    except TypeError:
        return budget.admit(now, role)''',
    "app._admit",
)

text = p.read_text(encoding="utf-8")
old = "budget.admit(machine.clock(), role, burst=False)"
new = "_admit(budget, machine.clock(), role)"
if old in text:
    text = text.replace(old, new)
    p.write_text(text, encoding="utf-8", newline="")
    print("ok app.admit -> _admit")
else:
    print("skip app.admit -> _admit: already patched")

p = ROOT / "tests" / "test_budget_total.py"
text = p.read_text(encoding="utf-8")
old = '''def test_declared_total_matches_the_budget_total():
    from egress.plan.budget import declared_total
    assert declared_total(PROFILE, confirm=True) == Budget(PROFILE, confirm=True).total("web")
    assert declared_total(PROFILE, confirm=True, role="unknown") == Budget(PROFILE, confirm=True).total("unknown")
    assert declared_total(PROFILE, hard_cap=4) == Budget(PROFILE, hard_cap=4).total("web")
    assert declared_total(PROFILE, honeypot="high") == Budget(PROFILE, honeypot="high").limit("web")'''
new = '''def test_declared_total_matches_the_budget_total():
    from egress.plan.budget import declared_total
    assert declared_total(PROFILE, confirm=True, role="web") == Budget(PROFILE, confirm=True).total("web")
    assert declared_total(PROFILE, confirm=True, role="unknown") == Budget(PROFILE, confirm=True).total("unknown")
    assert declared_total(PROFILE, hard_cap=4, role="web") == Budget(PROFILE, hard_cap=4).total("web")
    assert declared_total(PROFILE, honeypot="high", role="web") == Budget(PROFILE, honeypot="high").limit("web")'''
if old in text:
    text = text.replace(old, new)
    p.write_text(text, encoding="utf-8", newline="")
    print("ok test_budget_total.declared_total")
else:
    print("skip test_budget_total.declared_total: already patched")

print("done")
