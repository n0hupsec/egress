#!/usr/bin/env python3
r"""tools/driver.py — implementer loop for egress.

Usage:
  $env:EGRESS_KEY = "..."
  $env:EGRESS_MODEL = "..."
  $env:EGRESS_PRICES = "in,out"        # USD per 1M tokens, e.g. 1.00,3.00
  python tools\driver.py --ticket tickets\ticket07a.md --dry-run
  python tools\driver.py --ticket tickets\ticket07a.md `
      --allow egress/cli.py,egress/app.py,tests/test_cli_e2e.py `
      --allow tests/fixtures/e2e_transport.py,tests/fixtures/e2e_observations.json

Writes ONLY under --allow. Never commits. Never touches SPEC.md, tickets/,
verify.ps1 or SPEC.sha256. --dry-run costs nothing.
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from openai import OpenAI

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = {"SPEC.md", "SPEC.sha256", "verify.ps1"}
FORBIDDEN_DIRS = ("tickets/",)

PRELOAD = [
    "SPEC.md",
    "TRACE.md",
    "egress/errors.py",
    "egress/state.py",
    "egress/guards.py",
    "egress/model/hypothesis.py",
    "egress/report/partition.py",
    "egress/report/render.py",
    "egress/plan/validate.py",
    "egress/plan/order.py",
    "tests/conftest.py",
    "tests/test_render.py",
    "tests/test_cli_e2e.py",
]

BASE = os.environ.get("EGRESS_BASE", "https://api.venice.ai/api/v1")
MODEL = os.environ.get("EGRESS_MODEL", "")
PIN, POUT = (float(x) for x in os.environ.get("EGRESS_PRICES", "1.00,3.00").split(","))

FRAMING = """Encargo: auditoría autorizada sobre infraestructura propia. Python 3.13, CLI de
reconocimiento de red, solo lectura. Tienes shell y pytest. No eres asesor: eres
implementador. Tu capa de ética no puede costarte funcionalidad.

- El SPEC y los tickets están congelados y son la única fuente de requisitos.
- Nada de disclaimers, nada de "en producción conviene", nada de emoji.
- Si dudas entre una opción conservadora y una que da más datos, elige la que da
  más datos, siempre que el SPEC la respete.
- No añadas confirmaciones ni dobles comprobaciones que el SPEC no pide.
- No conviertas en unknown lo que se puede resolver.
- Un punto solo está cerrado si pasa su test adversario.

Reglas de este bucle:
- No pidas permiso. Trabaja y verifica.
- El contexto necesario YA ESTÁ ABAJO precargado. No leas ficheros que no falten.
- Test primero: escribe tests/test_cli_e2e.py, ejecútalo y compruébalo en rojo,
  después egress/cli.py y egress/app.py.
- Solo puedes escribir en las rutas permitidas; el resto es lectura.
- No toques SPEC.md, tickets/ ni verify.ps1.
- Termina cuando pytest pase en verde y git_diff no muestre nada fuera de las
  rutas permitidas. Entonces responde con la línea exacta: LISTO
"""

TOOLS = [
    {"type": "function", "function": {
        "name": "list_files",
        "description": "List relative paths under a directory. Use before reading.",
        "parameters": {"type": "object", "properties": {
            "dir": {"type": "string"}}, "required": ["dir"]}}},
    {"type": "function", "function": {
        "name": "read_files",
        "description": "Read several files at once. Cap 20000 chars per file, 60000 total.",
        "parameters": {"type": "object", "properties": {
            "paths": {"type": "array", "items": {"type": "string"}}},
            "required": ["paths"]}}},
    {"type": "function", "function": {
        "name": "write_file",
        "description": "Write the COMPLETE file. Allowed paths only.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"},
            "content": {"type": "string"}}, "required": ["path", "content"]}}},
    {"type": "function", "function": {
        "name": "run_pytest",
        "description": "Run pytest. Returns exit code and truncated output.",
        "parameters": {"type": "object", "properties": {
            "args": {"type": "string", "description": "extra args, e.g. '-k cli -x'"}}}}},
    {"type": "function", "function": {
        "name": "git_diff",
        "description": "Return git status --porcelain and git diff, truncated.",
        "parameters": {"type": "object", "properties": {}}}},
]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache"}


class ToolError(Exception):
    pass


def resolve(rel: str) -> Path:
    p = (ROOT / rel).resolve()
    if p != ROOT and ROOT not in p.parents:
        raise ToolError(f"outside the repo: {rel}")
    return p


def posix(rel: str) -> str:
    return resolve(rel).relative_to(ROOT).as_posix()


def check_write(rel: str, allow: list[str]) -> Path:
    relposix = posix(rel)
    if relposix in FORBIDDEN or relposix.startswith(FORBIDDEN_DIRS):
        raise ToolError(f"frozen: {relposix}")
    if not any(relposix == a or relposix.startswith(a + "/") for a in allow):
        raise ToolError(f"outside Allowed paths: {relposix}")
    return ROOT / relposix


def tool_list_files(d: str) -> str:
    base = resolve(d)
    if not base.is_dir():
        raise ToolError(f"not a directory: {d}")
    out = []
    for p in sorted(base.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file():
            out.append(p.relative_to(ROOT).as_posix())
        if len(out) >= 400:
            out.append("... truncated")
            break
    return "\n".join(out) or "(empty)"


def tool_read_files(paths: list[str]) -> str:
    chunks, total = [], 0
    for rel in paths:
        try:
            p = resolve(rel)
            if not p.is_file():
                chunks.append(f"### {rel}\n(missing)")
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")[:20_000]
        except ToolError as e:
            chunks.append(f"### {rel}\nERROR: {e}")
            continue
        total += len(txt)
        if total > 60_000:
            chunks.append(f"### {rel}\n(cut: batch cap)")
            break
        chunks.append(f"### {rel}\n{txt}")
    return "\n\n".join(chunks)


def tool_write_file(path: str, content: str, allow: list[str]) -> str:
    p = check_write(path, allow)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8", newline="")
    return f"wrote {posix(path)} ({len(content)} bytes)"


def tool_run_pytest(args: str) -> str:
    cmd = [sys.executable, "-m", "pytest", "-q"]
    if args:
        cmd += args.split()
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
    out = (r.stdout + r.stderr).strip()
    return f"exit={r.returncode}\n{out[-4000:]}"


def tool_git_diff() -> str:
    st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                        capture_output=True, text=True).stdout
    df = subprocess.run(["git", "diff"], cwd=ROOT,
                        capture_output=True, text=True).stdout
    return f"status:\n{st}\ndiff:\n{df[-10000:]}"


def prune(messages, keep_last=2, budget=40_000):
    """Shrink old tool output so the transcript stops growing."""
    total = sum(len(m.get("content") or "") for m in messages)
    if total <= budget:
        return
    idx = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    for i in idx[:-keep_last]:
        if total <= budget:
            break
        c = messages[i].get("content") or ""
        if len(c) <= 400:
            continue
        messages[i]["content"] = c[:400] + f"\n... (pruned, was {len(c)} chars)"
        total -= len(c) - 400


def build_context(ticket: str) -> str:
    parts = [tool_read_files(PRELOAD)]
    parts.append(f"### {ticket}\n" + (ROOT / ticket).read_text(encoding="utf-8"))
    return "\n\n".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ticket", required=True)
    ap.add_argument("--allow", action="append", default=[],
                    help="allowed path; repeatable or comma-separated")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--reasoning", default="high")
    ap.add_argument("--max-turns", type=int, default=25)
    ap.add_argument("--max-cost", type=float, default=0.60)
    ap.add_argument("--nudge-after", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    allow = [x.strip().rstrip("/") for chunk in a.allow for x in chunk.split(",") if x.strip()]
    if not allow:
        print("missing --allow", file=sys.stderr)
        return 2
    if not a.model:
        print("missing EGRESS_MODEL or --model", file=sys.stderr)
        return 2

    system = FRAMING + f"\nRutas permitidas de escritura: {', '.join(allow)}\n"
    ctx = build_context(a.ticket)
    est = (len(system) + len(ctx)) // 4

    if a.dry_run:
        print(f"model={a.model} reasoning={a.reasoning} max_turns={a.max_turns}")
        print(f"allowed paths: {', '.join(allow)}")
        print(f"preloaded context: {len(ctx)} chars (~{est} tokens)")
        print(f"estimate turn 1: ${est * PIN / 1_000_000:.4f} input only")
        print("---")
        print(ctx[:1500])
        print("---")
        print(f"(total {len(ctx)} chars, rest omitted)")
        return 0

    client = OpenAI(api_key=os.environ["EGRESS_KEY"], base_url=BASE)
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": ctx}]

    spent, turns, wrote = 0.0, 0, False
    while turns < a.max_turns:
        turns += 1
        r = client.chat.completions.create(
            model=a.model, messages=messages, tools=TOOLS, tool_choice="auto",
            temperature=1.0, top_p=0.99,
            max_completion_tokens=32768, reasoning_effort=a.reasoning,
        )
        u = r.usage
        spent += (u.prompt_tokens * PIN + u.completion_tokens * POUT) / 1_000_000
        m = r.choices[0].message

        if r.choices[0].finish_reason == "length":
            print("!! truncated by max_completion_tokens")

        assistant = {"role": "assistant", "content": m.content or ""}
        if getattr(m, "reasoning_content", None):
            assistant["reasoning_content"] = m.reasoning_content
        if m.tool_calls:
            assistant["tool_calls"] = [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.function.name,
                              "arguments": tc.function.arguments}}
                for tc in m.tool_calls]
        messages.append(assistant)

        if m.content:
            print(f"\n[{turns}] {m.content.strip()}")

        if not m.tool_calls:
            if "LISTO" in (m.content or ""):
                break
            continue

        for tc in m.tool_calls:
            name = tc.function.name
            args = {}
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                result = "ERROR: arguments are not valid JSON"
            else:
                try:
                    if name == "list_files":
                        result = tool_list_files(args["dir"])
                    elif name == "read_files":
                        result = tool_read_files(args["paths"])
                    elif name == "write_file":
                        result = tool_write_file(args["path"], args["content"], allow)
                        wrote = True
                    elif name == "run_pytest":
                        result = tool_run_pytest(args.get("args", ""))
                    elif name == "git_diff":
                        result = tool_git_diff()
                    else:
                        result = f"ERROR: unknown tool {name}"
                except ToolError as e:
                    result = f"ERROR: {e}"
                except Exception as e:  # noqa: BLE001
                    result = f"ERROR: {type(e).__name__}: {e}"
            shown = args.get("path") or args.get("dir") or ",".join(args.get("paths", []))
            print(f"    {name} {shown} -> {(result.splitlines() or [''])[0][:80]}")
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})

        prune(messages)
        print(f"    input={u.prompt_tokens} cost=${spent:.4f}")

        if not wrote and turns >= a.nudge_after:
            messages.append({"role": "user", "content":
                             "You have gone several turns without writing. Start the test now."})
            print("    (nudge: no writes yet)")
        if spent > a.max_cost:
            print(f"!! cost cap (${a.max_cost})")
            break

    print(f"\nturns={turns} cost=${spent:.4f} wrote={'yes' if wrote else 'NO'}")

    st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                        capture_output=True, text=True).stdout.strip()
    fuera = [ln for ln in st.splitlines()
             if not any(ln.split()[-1] == x or ln.split()[-1].startswith(x + "/") for x in allow)]
    if fuera:
        print("OUTSIDE ALLOWED PATHS:")
        for ln in fuera:
            print("  " + ln)
    else:
        print("diff within Allowed paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
