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


p = ROOT / "egress" / "analyze" / "extract.py"

replace_once(
    p,
    '''import math
import ipaddress
import re
from urllib.parse import urlsplit
from dataclasses import dataclass''',
    '''import math
import ipaddress
import re
from urllib.parse import urlsplit
from dataclasses import dataclass

from egress.collect.scope_local import is_local_host''',
    "extract.import",
)

replace_once(
    p,
    '''def _host_kind(host, siblings):
    if any(host == sibling or host.endswith("." + sibling) for sibling in siblings):''',
    '''def _host_kind(host, siblings):
    if any(host.endswith("." + sibling) for sibling in siblings):''',
    "extract._host_kind",
)

replace_once(
    p,
    '''            if own and host not in (own, "localhost", "127.0.0.1"):
                if not re.search(r"/(?:api|rest|graphql|v\\d+)(?:/|$)", url):
                    continue''',
    '''            if own and host not in (own, "localhost", "127.0.0.1") and not is_local_host(host):
                if not re.search(r"/(?:api|rest|graphql|v\\d+)(?:/|$)", url):
                    continue''',
    "extract.js_endpoints",
)

p = ROOT / "egress" / "pipeline.py"

replace_once(
    p,
    '''    findings.extend(
        analyze(
            text,
            source=url,
            pages=[(page.url, page.body) for page in own],
            notes=notes,
        )
    )
    for page in other:
        findings.extend(
            analyze(
                page.body,
                source=page.url,
                pages=[(page.url, page.body)],
                notes=notes,
            )
        )''',
    '''    findings.extend(
        analyze(
            text,
            source=url,
            siblings=(base_host,),
            pages=[(page.url, page.body) for page in own],
            notes=notes,
        )
    )
    for page in other:
        findings.extend(
            analyze(
                page.body,
                source=page.url,
                siblings=(base_host,),
                pages=[(page.url, page.body)],
                notes=notes,
            )
        )''',
    "pipeline.collect.siblings",
)

print("done")
