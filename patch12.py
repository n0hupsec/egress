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


# 1. pace: restore wait's contract, add wait_exact.
p = ROOT / "egress" / "collect" / "pace.py"

replace_once(
    p,
    '''    if high >= low and high > 0:
        sleep(random.uniform(low, high))''',
    '''    if high > low:
        sleep(random.uniform(low, high))


def wait_exact(seconds, sleep=time.sleep):
    """Sleep exactly this many seconds; used for a server's Retry-After.

    wait() never sleeps on equal bounds, so a fixed wait needs its own entry
    point. This is still the only module in the tree that sleeps on purpose.
    """
    try:
        seconds = float(seconds or 0)
    except (TypeError, ValueError):
        return
    if seconds > 0:
        sleep(seconds)''',
    "pace.wait_exact",
)

# 2. transport: use wait_exact for Retry-After.
p = ROOT / "egress" / "collect" / "transport.py"

replace_once(
    p,
    '''    seconds = _retry_after(response.headers)
    if seconds:
        pace.wait((seconds, seconds))''',
    '''    seconds = _retry_after(response.headers)
    if seconds:
        pace.wait_exact(seconds)''',
    "transport.maybe_wait",
)

print("done")
