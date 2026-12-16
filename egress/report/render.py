"""Report formatting, color and caps (SPEC §23 caps, §24 format).

Green ONLY in MAIN with a direct observation, no high honeypot and (preauth OR
interest>=70), always marked [+]. --no-color drops ANSI but keeps the [+] marker.
60 CANDIDATES, with truncation declared. --format json|md.

07a additions: an optional `header` dict (from build_header) is printed above
MAIN and its warnings are printed here; `brief` omits only the hypothesis and
assumptions of each item, never the command, never [+].
"""
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from egress.report.header import FIELDS

MAIN_CAP = 40
CANDIDATES_CAP = 60
ANSI_GREEN = "\x1b[32m"
ANSI_RESET = "\x1b[0m"

COMMAND_HELP = (
    "commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code "
    "(200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says "
    "why: DNS, refused or timeout); 'curl -s' prints the body; "
    "'curl -sI' prints the headers."
)

LEGEND = (
    "[+] means defended in MAIN: a direct observation, no high honeypot and either a",
    " preauth signal or an interest >= 70. It does not mean reachable; V1 is inference",
    " or a single weak source."
)


@dataclass(frozen=True)
class RenderResult:
    fmt: str
    green_ids: frozenset
    main_truncated: bool
    candidates_truncated: bool
    truncation_notice: Optional[str]
    text: Optional[str] = None
    data: Optional[dict] = None


GREEN_INTEREST = 70


def _green_eligible(item: dict) -> bool:
    """SPEC 24: a door, not a hint. Observed, not a honeypot, worth the trip."""
    if not item.get("has_direct_observation"):
        return False
    level = item.get("honeypot") or (item.get("interest_inputs") or {}).get("honeypot")
    if level == "high":
        return False
    if item.get("signal") == "preauth":
        return True
    return float(item.get("interest", 0)) >= GREEN_INTEREST


def _header_lines(header: dict) -> list:
    """Header block. Warnings first as [!] lines, then the fixed fields."""
    lines = [f"[!] {w}" for w in (header.get("warnings") or ())]
    if lines:
        lines.append("")
    for name in FIELDS:
        if name == "warnings":
            continue
        value = header.get(name)
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value) if value else "-"
        if value is None or value == "":
            value = "-"
        lines.append(f"{name}: {value}")
    return lines


def _reasoning_lines(item, block, brief):
    """SPEC §17 and §24: reasoning visible by default, collapsed by --brief."""
    if brief:
        return
    reasoning = item.get("reasoning") or {}
    for fact in reasoning.get("observed") or []:
        block.append(
            f"    observed: {fact.get('text')} [{fact.get('src')} {fact.get('timestamp')}]"
        )
    for inference in reasoning.get("inference") or []:
        block.append(f"    inference: {inference}")
    bridge = reasoning.get("bridging_assumption")
    if bridge:
        block.append(f"    bridge: {bridge}")
    change = reasoning.get("what_would_change_it") or {}
    if change.get("downgrade"):
        block.append(f"    downgrade: {change['downgrade']}")
    if change.get("upgrade"):
        block.append(f"    upgrade: {change['upgrade']}")
    for question in reasoning.get("open_questions") or []:
        block.append(f"    open: {question}")


KIND_LABELS = {
    "js_endpoint": "endpoint",
    "api_base": "api base",
    "admin_panel": "admin panel",
    "injectable_param": "input",
    "internal_hostname": "internal host",
    "staging_hostname": "staging host",
    "dns_record": "dns",
    "rdns": "rdns",
    "secret_candidate": "candidate secret",
    "version_disclosure": "version",
    "security_header_absent": "missing headers",
    "proxy_header": "proxy header",
    "https_redirect_absent": "no https",
    "ssrf_param": "url parameter",
    "static_asset": "asset",
    "sourcemap": "source map",
    "html_comment": "comment",
    "disallowed_path": "robots",
    "xss_indicated": "xss hint",
    "cookie_flag_absent": "cookie flag",
    "sri_absent": "no sri",
    "mixed_content": "mixed content",
    "default_page": "default page",
    "verbose_error": "verbose error",
    "auth_challenge": "auth",
    "txt_token": "txt token",
    "spf_include": "spf",
    "redirect_target": "redirect",
    "cors_origin": "cors",
    "csp_host": "csp",
    "cookie_domain": "cookie domain",
    "preconnect": "preconnect",
    "form_action": "form",
    "known_cve": "cve",
    "tls_banner": "tls",
}

def _described(item, kind):
    """The row label: the static that declared it, or the plain kind.

    A declaration that points at another host names it, because there the row
    is not about this target at all.
    """
    declared = str(item.get("declared") or "")
    if not declared:
        return KIND_LABELS.get(kind, kind.replace("_", " "))
    name = declared.rsplit("/", 1)[-1]
    other = urlsplit(declared).hostname
    own = urlsplit(str(item.get("url") or "")).hostname
    if other and other != own:
        return f"declared in {name} ({other})"
    return "declared in " + name


def _summary_table(items, greens, label, why="", start=1):
    """One aligned line per finding: kind, value, grade, interest, why, description."""
    header = ["#", "kind", "value", "grade", "interest", "why", "description"]
    rows = []
    for offset, item in enumerate(items, start):
        kind = str(item.get("kind", "-"))
        rows.append([
            str(offset),
            kind,
            str(item.get("value", "")).replace("|", "\\|")[:60],
            str(item.get("veracity", "-")),
            str(item.get("interest", "-")),
            why,
            _described(item, kind),
        ])
    if not rows:
        return []
    widths = [
        max(len(header[index]), *(len(row[index]) for row in rows))
        for index in range(len(header))
    ]

    def line(cells):
        padded = [cell.ljust(widths[index]) for index, cell in enumerate(cells)]
        return "| " + " | ".join(padded) + " |"

    out = [line(header), "| " + " | ".join("-" * width for width in widths) + " |"]
    out.extend(line(row) for row in rows)
    out.append("")
    return out


def _md_block(item: dict, *, green: bool, color: bool, candidate: bool,
              brief: bool = False, number=None) -> list:
    """One self-contained md block for an item.

    Layout: a head line (id, veracity, interest) with the [+] marker when green;
    ANSI wraps only the marker+id label, never the veracity/interest, the
    hypothesis or the command. Candidates always carry a why_unverified line
    ('why_unverified: -' when empty/absent). The command is on its own line,
    prefixed '$ ' inside a 4-space md code block, never ANSI-wrapped. Missing
    fields (including id) never raise: everything is read with .get. With brief
    the hypothesis line is omitted; the command and [+] stay.
    """
    item_id = item.get("id", "-")
    prefix = f"[{number}] " if number is not None else ""
    label = f"{prefix}{'[+] ' if green else ''}{item_id}"
    if green and color:
        label = f"{ANSI_GREEN}{label}{ANSI_RESET}"
    head = label
    extras = []
    if item.get("veracity") is not None:
        extras.append(str(item["veracity"]))
    if item.get("interest") is not None:
        interest = float(item["interest"])
        extras.append(f"interest={interest:g}")
    if extras:
        head += "  " + "  ".join(extras)

    block = [head]
    if candidate:
        block.append(f"    why_unverified: {item.get('why_unverified') or '-'}")
    if item.get("hypothesis") and not brief:
        block.append(f"    {item['hypothesis']}")
    if item.get("declared"):
        block.append(f"    declared: {item['declared']}")
    _reasoning_lines(item, block, brief)
    if item.get("command"):
        # last in the item: a real md code block — a blank line, then the command
        # line indented with exactly 4 spaces and a '$ ' prefix, never ANSI-wrapped.
        block.append("")
        block.append(f"    $ {item['command']}")
    return block


def render(main, candidates, *, fmt: str = "md", color: bool = True,
           brief: bool = False, header: Optional[dict] = None,
           degraded=()) -> RenderResult:
    if fmt not in ("md", "json"):
        raise ValueError(f"unknown format {fmt!r}; use 'md' or 'json'")
    if header is not None and not isinstance(header, dict):
        raise TypeError(f"header must be dict, got {type(header)!r}")

    main_shown = list(main)[:MAIN_CAP]
    cand_shown = list(candidates)[:CANDIDATES_CAP]
    main_trunc = len(main) > MAIN_CAP
    cand_trunc = len(candidates) > CANDIDATES_CAP

    notice = None
    if main_trunc or cand_trunc:
        notice = (
            f"output truncated: showing {len(main_shown)}/{len(main)} MAIN, "
            f"{len(cand_shown)}/{len(candidates)} CANDIDATES (caps 40/60)"
        )

    # Green is decided per item by position (aligned with main_shown), not by id,
    # so items without an id still get an independent verdict.
    green_flags = [_green_eligible(i) for i in main_shown]
    green_ids = frozenset(
        i.get("id", "-") for i, g in zip(main_shown, green_flags) if g
    )

    if fmt == "json":
        def _row(item, green):
            row = {**item, "green": green, "marker": "[+]" if green else ""}
            if brief:
                row.pop("hypothesis", None)
                row.pop("assumptions", None)
            return row

        data = {
            "main": [_row(i, g) for i, g in zip(main_shown, green_flags)],
            "candidates": [_row(c, False) for c in cand_shown],
            "degraded": list(degraded),
            "truncation": {
                "main_truncated": main_trunc,
                "candidates_truncated": cand_trunc,
                "notice": notice,
            },
        }
        if header is not None:
            data["header"] = header
            data["legend"] = LEGEND
        return RenderResult("json", green_ids, main_trunc, cand_trunc, notice, data=data)

    lines = []
    if header is not None:
        lines.extend(_header_lines(header))
        lines.append(COMMAND_HELP)
        lines.append("")
        lines.append("legend: " + "".join(LEGEND))
        lines.append("")
    lines.append("MAIN")
    lines.extend(_summary_table(main_shown, green_flags, "", "confirmed"))
    for number, (i, g) in enumerate(zip(main_shown, green_flags), 1):
        lines.extend(
            _md_block(i, green=g, color=color, candidate=False, brief=brief, number=number)
        )
    lines.append("")
    lines.append("CANDIDATES")
    lines.extend(_summary_table(cand_shown, [False] * len(cand_shown), "", "never checked"))
    base = len(main_shown)
    for offset, c in enumerate(cand_shown, 1):
        # candidates never green (SPEC §24)
        lines.extend(
            _md_block(
                c, green=False, color=color, candidate=True, brief=brief,
                number=base + offset,
            )
        )
    if notice:
        lines.append("")
        lines.append(notice)
    if degraded:
        lines.append("")
        if brief:
            lines.append(f"degraded: {len(degraded)}")
        else:
            lines.append(f"DEGRADED ({len(degraded)})")
            lines.extend(f"  [!] {item}" for item in degraded)
    return RenderResult("md", green_ids, main_trunc, cand_trunc, notice,
                        text="\n".join(lines))
