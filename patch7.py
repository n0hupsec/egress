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
    "from dataclasses import replace",
    "from dataclasses import asdict, replace",
    "app.import.asdict",
)

replace_once(
    p,
    '''        "evidence": [
            {
                "id": f"ev-{observation.id}",
                "kind": observation.kind,
                "weight": observation.weight,
                "ruled_out": observation.ruled_out,
            }
        ],''',
    '''        "evidence": [
            {
                "id": f"ev-{observation.id}",
                "kind": observation.kind,
                "weight": observation.weight,
                "ruled_out": observation.ruled_out,
                "executed": observation.executed,
                "source": observation.source,
                "source_strength": observation.source_strength,
                "basis": observation.basis,
                "signal": observation.signal,
            }
        ],''',
    "app._hypothesis.evidence",
)

replace_once(
    p,
    '''def _regrade(hypothesis, observation, honeypot, refuted=False):
    """A confirmation moves the grade: the alternative is ruled out (SPEC 18)."""
    if refuted:
        confirmed = replace(observation, executed=True, ruled_out=True, source_strength="strong")
    else:
        confirmed = replace(
            observation,
            executed=True,
            ruled_out=True,
            source_strength="strong",
            weight="decisive",
        )
    hypothesis["veracity"] = _cap_veracity(
        compute_veracity([confirmed], refuted=refuted).grade, honeypot
    )''',
    '''def _observation_from_evidence(entry):
    """Rebuild an Observation from an evidence dict; missing fields get defaults."""
    return Observation(
        id=str(entry.get("id") or "ev"),
        kind=str(entry.get("kind") or "port_state"),
        weight=str(entry.get("weight") or "supporting"),
        ruled_out=bool(entry.get("ruled_out", False)),
        executed=bool(entry.get("executed", False)),
        source=str(entry.get("source") or "transport:analyze"),
        source_strength=str(entry.get("source_strength") or "weak"),
        basis=str(entry.get("basis") or "inference"),
        signal=entry.get("signal"),
    )


def _regrade(hypothesis, observation, honeypot, refuted=False):
    """A confirmation moves the grade: the alternative is ruled out (SPEC 18)."""
    if refuted:
        confirmed = replace(observation, executed=True, ruled_out=True, source_strength="strong")
    else:
        confirmed = replace(
            observation,
            executed=True,
            ruled_out=True,
            source_strength="strong",
            weight="decisive",
            basis="observed",
        )
    evidence = hypothesis.setdefault("evidence", [])
    evidence.append(asdict(confirmed))
    seen = [_observation_from_evidence(entry) for entry in evidence]
    hypothesis["veracity"] = _cap_veracity(
        compute_veracity(seen, refuted=refuted).grade, honeypot
    )''',
    "app._regrade",
)

print("done")
