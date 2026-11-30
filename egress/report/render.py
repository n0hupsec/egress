"""Report formatting, color and caps (SPEC §23 caps, §24 format).

Green ONLY in MAIN with a direct observation AND (signal OR interest>=60), always
marked [+]. --no-color drops ANSI but keeps the [+] marker. Caps: 40 MAIN /
60 CANDIDATES, with truncation declared. --format json|md.
"""
from dataclasses import dataclass
from typing import Optional

MAIN_CAP = 40
CANDIDATES_CAP = 60
ANSI_GREEN = "\x1b[32m"
ANSI_RESET = "\x1b[0m"


@dataclass(frozen=True)
class RenderResult:
    fmt: str
    green_ids: frozenset
    main_truncated: bool
    candidates_truncated: bool
    truncation_notice: Optional[str]
    text: Optional[str] = None
    data: Optional[dict] = None


def _green_eligible(item: dict) -> bool:
    return bool(item.get("has_direct_observation")) and (
        bool(item.get("signal")) or int(item.get("interest", 0)) >= 60
    )


def _md_block(item: dict, *, green: bool, color: bool, candidate: bool) -> list:
    """One self-contained md block for an item.

    Layout: a head line (id, veracity, interest) with the [+] marker when green;
    ANSI wraps only the marker+id label, never the veracity/interest, the
    hypothesis or the command. Candidates always carry a why_unverified line
    ('why_unverified: -' when empty/absent). The command is on its own line,
    prefixed '$ ' inside a 4-space md code block, never ANSI-wrapped. Missing
    fields (including id) never raise: everything is read with .get.
    """
    item_id = item.get("id", "-")
    label = f"{'[+] ' if green else ''}{item_id}"
    if green and color:
        label = f"{ANSI_GREEN}{label}{ANSI_RESET}"
    head = label
    extras = []
    if item.get("veracity") is not None:
        extras.append(str(item["veracity"]))
    if item.get("interest") is not None:
        extras.append(f"interest={item['interest']}")
    if extras:
        head += "  " + "  ".join(extras)

    block = [head]
    if candidate:
        block.append(f"    why_unverified: {item.get('why_unverified') or '-'}")
    if item.get("hypothesis"):
        block.append(f"    {item['hypothesis']}")
    if item.get("command"):
        # last in the item: a real md code block — a blank line, then the command
        # line indented with exactly 4 spaces and a '$ ' prefix, never ANSI-wrapped.
        block.append("")
        block.append(f"    $ {item['command']}")
    return block


def render(main, candidates, *, fmt: str = "md", color: bool = True) -> RenderResult:
    if fmt not in ("md", "json"):
        raise ValueError(f"unknown format {fmt!r}; use 'md' or 'json'")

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
        data = {
            "main": [
                {**i, "green": g, "marker": "[+]" if g else ""}
                for i, g in zip(main_shown, green_flags)
            ],
            "candidates": [{**c} for c in cand_shown],
            "truncation": {
                "main_truncated": main_trunc,
                "candidates_truncated": cand_trunc,
                "notice": notice,
            },
        }
        return RenderResult("json", green_ids, main_trunc, cand_trunc, notice, data=data)

    lines = ["MAIN"]
    for i, g in zip(main_shown, green_flags):
        lines.extend(_md_block(i, green=g, color=color, candidate=False))
    lines.append("")
    lines.append("CANDIDATES")
    for c in cand_shown:
        # candidates never green (SPEC §24)
        lines.extend(_md_block(c, green=False, color=color, candidate=True))
    if notice:
        lines.append("")
        lines.append(notice)
    return RenderResult("md", green_ids, main_trunc, cand_trunc, notice,
                        text="\n".join(lines))
