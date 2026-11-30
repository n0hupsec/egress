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


def _md_main_line(item: dict, green: bool, color: bool) -> str:
    marker = "[+] " if green else ""
    body = f"{marker}{item['id']}"
    if green and color:
        return f"{ANSI_GREEN}{body}{ANSI_RESET}"
    return body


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

    green_ids = frozenset(i["id"] for i in main_shown if _green_eligible(i))

    if fmt == "json":
        data = {
            "main": [
                {"id": i["id"], "green": i["id"] in green_ids,
                 "marker": "[+]" if i["id"] in green_ids else ""}
                for i in main_shown
            ],
            "candidates": [{"id": c["id"]} for c in cand_shown],
            "truncation": {
                "main_truncated": main_trunc,
                "candidates_truncated": cand_trunc,
                "notice": notice,
            },
        }
        return RenderResult("json", green_ids, main_trunc, cand_trunc, notice, data=data)

    lines = ["MAIN"]
    for i in main_shown:
        lines.append(_md_main_line(i, i["id"] in green_ids, color))
    lines.append("")
    lines.append("CANDIDATES")
    for c in cand_shown:
        lines.append(c["id"])  # candidates never green (SPEC §24)
    if notice:
        lines.append("")
        lines.append(notice)
    return RenderResult("md", green_ids, main_trunc, cand_trunc, notice,
                        text="\n".join(lines))
