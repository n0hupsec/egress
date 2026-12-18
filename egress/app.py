"""Application wiring for ticket 07a (SPEC §6, §11, §16, §18, §19, §20, §21, §23, §24).

run(url, *, machine, transport, fmt, color, brief, engagement, sources_transport,
    executor, noise) walks the state machine end to end:

    INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> OBSERVE_HOST -> ANALYZE ->
    PLAN -> PROBE -> SELECT -> REPORT -> EXIT

Report-only is the default: enter_probe() jumps straight to SELECT unless
--confirm is set and budget remains. The transport is injected; the fake is a
test double only.

Nothing here uses a fixed timestamp: every observation is stamped from
machine.clock(). Veracity is computed per hypothesis, interest from its explicit
input dict, the honeypot exactly once over the target, and a "high" honeypot
scales the probabilities and caps veracity at V2.
"""
import sys
import importlib
import hashlib
import random
import secrets
from dataclasses import asdict, replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from egress import guards, pipeline
from egress.pipeline import _is_external
from egress.analyze import posture
from egress.plan import gambles, ports
from egress.collect.probes import connect as probe_connect
from egress.collect import pace, transport
from egress.infer import honeypot_signals
from egress.infer.resolve import resolve
from egress.plan.budget import Budget, declared_total, load_profile
from egress.plan.scope import covers
from egress.model.honeypot import compute_honeypot
from egress.model.hypothesis import Hypothesis
from egress.model.interest import compute_interest
from egress.model.observation import Observation
from egress.model.veracity import compute_veracity
from egress.plan.order import order_hypotheses
from egress.plan.validate import ValidationError, validate_hypothesis
from egress.collect.recon import PASSIVE_WINDOW
from egress.report.header import build_header, iso_z
from egress.report.partition import partition
from egress.report.render import render

_VERACITY_RANK = {"V0": 0, "V1": 1, "V2": 2, "V3": 3, "V4": 4}
_PATH_KINDS = frozenset({"disallowed_path", "api_base", "sourcemap", "html_comment"})
_HOST_KINDS = frozenset({"dns_record", "rdns", "internal_hostname", "staging_hostname"})
ROUTE_KINDS = frozenset({"js_endpoint", "static_asset", "api_base", "disallowed_path", "sourcemap", "html_comment", "xss_indicated", "admin_panel"})
_DATA_DIRS = (
    Path(__file__).resolve().parent / "data",
    Path(__file__).resolve().parent.parent / "data",
)


def _data(name):
    """Data ships beside the package first, then from the source checkout."""
    for directory in _DATA_DIRS:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return _DATA_DIRS[-1] / name


_PORT_ROLES = {}


def _port_role(port):
    """Role for a port; loaded on first use so import never reads the disk."""
    if not _PORT_ROLES:
        for role, numbers in ports.load_roles(_data("ports_by_role.yaml")).items():
            for number in numbers:
                _PORT_ROLES.setdefault(number, role)
    return _PORT_ROLES.get(port)


def _note_host(machine, url):
    """A host counts only when the URL names one; a bare path names none."""
    host = urlsplit(url).hostname
    if not host:
        return
    if not hasattr(machine, "hosts"):
        machine.hosts = set()
    machine.hosts.add(host)


def _target_probes(transport, url):
    """The TLS handshake the target saw, never the ones spent on public sources."""
    host = urlsplit(url).hostname or ""
    counter = getattr(transport, "probes_for", None)
    if callable(counter):
        return int(counter(host))
    return 0


def _client_label(client):
    """What the operator is leaving on the wire, for the report header."""
    name = getattr(client, "client", "")
    policy = getattr(client, "tls_policy", "")
    if not name:
        return ""
    label = f"{name} | tls {policy}" if policy else str(name)
    if getattr(client, "iface_ignored", False):
        label += " | iface ignored"
    note = getattr(client, "tls_note", "")
    return f"{label} | {note}" if note else label


DEFAULT_PROFILE = ""  # empty means the newest Chrome profile the build ships


def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False, language="", tls_probe=False):
    """Return the transport named by --transport.

    The fake is a test double living in egress/fixtures; it is loaded lazily so
    the package itself never imports the test tree. An unknown name is an
    unclassified runtime failure (exit 1).
    """
    if name == "fake":
        return importlib.import_module("egress.fixtures.fake").FakeTransport()
    if ca_bundle:
        try:
            with open(ca_bundle, "rb") as handle:
                handle.read(1)
        except OSError as exc:
            raise transport.TransportError(f"--ca-bundle {ca_bundle!r}: {exc}") from None
    if name == "real":
        if impersonate != "none":
            try:
                from egress.collect.impersonate import ImpersonatedTransport

                return ImpersonatedTransport(
                    profile=impersonate or DEFAULT_PROFILE,
                    user_agent=user_agent,
                    referer=referer,
                    proxy=proxy,
                    iface=iface,
                    ca_bundle=ca_bundle,
                    insecure=insecure,
                    language=language,
                    tls_probe=tls_probe,
                )
            except transport.TransportError:
                if impersonate:
                    raise
                sys.stderr.write(
                    "warning: curl_cffi is not installed, so the client falls back "
                    "to the stdlib and leaves a Python TLS fingerprint. "
                    "Install it with: pip install curl_cffi\n"
                )
        return transport.HttpTransport(
            iface=iface,
            proxy=proxy,
            user_agent=user_agent,
            referer=referer,
            ca_bundle=ca_bundle,
            insecure=insecure,
            language=language,
        )
    raise RuntimeError(f"unknown transport {name!r}")


def _hard_cap(machine):
    """--budget caps only when given; None lets the profile decide (SPEC 15)."""
    if getattr(machine, "budget_given", None) is False:
        return None
    cap = int(getattr(machine, "budget", 0) or 0)
    return max(0, cap - int(getattr(machine, "spent", 0) or 0))


def _role(hypotheses):
    """The first real role; unknown when every row lacks one."""
    return next(
        (h.get("role") for h in hypotheses if h.get("role") not in (None, "", "unknown")),
        "unknown",
    )


def _main_eligible(item):
    """Mirror of the §3 partition rule, used only to set the tier pre-validate."""
    return (
        bool(item.get("has_direct_observation"))
        and int(item.get("alternatives_unresolved", 0) or 0) == 0
        and not item.get("heuristic_only", False)
    )


def _num(value, default=0.0):
    """A probability that is not a number still yields a number (SPEC 19)."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return number


def _p(raw):
    p = raw.get("p") or {}
    return {
        "via": _num(p.get("via")),
        "service": _num(p.get("service")),
        "cred": _num(p.get("cred")),
    }


def _observation(raw, index, stamp):
    """One Observation per transport dict, stamped from the machine clock."""
    return Observation(
        id=str(raw.get("id") or f"obs-{index}"),
        kind=str(raw.get("kind") or "port_state"),
        weight=str(raw.get("weight") or "supporting"),
        ruled_out=bool(raw.get("ruled_out", False)),
        executed=bool(raw.get("executed", False)),
        source=str(raw.get("source") or "transport:analyze"),
        source_strength=str(raw.get("source_strength") or "weak"),
        basis=str(raw.get("basis") or "inference"),
        signal=raw.get("signal"),
    )


def _cap_veracity(grade, honeypot):
    """A high honeypot caps the crossing at its cross_cap (SPEC §21)."""
    cap = getattr(honeypot, "cross_cap", None)
    if cap is None and getattr(honeypot, "level", None) == "high":
        cap = "V2"
    if not cap:
        return grade
    if _VERACITY_RANK.get(grade, 0) > _VERACITY_RANK.get(cap, 0):
        return cap
    return grade


def _interest_inputs(raw, honeypot=None, target=""):
    """The frozen snapshot a re-grade recomputes from (SPEC 19)."""
    url = str(raw.get("url") or "")
    path = urlsplit(url).path if url else ""
    external = bool(
        url.startswith("http") and target and urlsplit(url).hostname != urlsplit(target).hostname
    )
    return {
        "base": int(raw.get("base", 0) or 0),
        "role": str(raw.get("role") or "unknown"),
        "name_hints": int(raw.get("name_hints", 0) or 0),
        "signal": raw.get("signal"),
        "pivot": bool(raw.get("pivot")),
        "criticality": bool(raw.get("criticality")),
        "intel": int(raw.get("intel", 0) or 0),
        "blast_radius": str(raw.get("blast_radius") or "low"),
        "has_shell": bool(raw.get("has_shell", True)),
        "has_direct_observation": bool(raw.get("has_direct_observation")),
        "honeypot": getattr(honeypot, "level", "unknown"),
        "path_depth": len([part for part in path.split("/") if part]),
        "external": external,
        "occurrences": int(raw.get("occurrences", 1) or 1),
    }


def _interest(raw, honeypot, target=""):
    return compute_interest(_interest_inputs(raw, honeypot, target))


def _why_unverified(raw, observation):
    """SPEC §16: the concrete reason this row is a candidate, with its value."""
    if raw.get("why_unverified"):
        return str(raw["why_unverified"])
    seen = raw.get("observation") or observation.kind
    if raw.get("heuristic_only") and not raw.get("has_direct_observation"):
        return f"heuristic only, never checked from the lab: {seen}"
    if not raw.get("has_direct_observation"):
        return f"no direct observation yet: {seen}"
    pending = int(raw.get("alternatives_unresolved", 0) or 0)
    if pending:
        return f"{pending} alternative(s) still unresolved for {seen}"
    return f"no signal and low interest: {seen}"


def _promote_if(raw):
    """SPEC §16: the exact check that would move the row up, per kind."""
    change = raw.get("what_would_change_it") or {}
    return str(
        raw.get("promote_if")
        or change.get("upgrade")
        or "a direct observation confirms the hypothesis"
    )


def _hypothesis(raw, observation, ip, index, stamp, honeypot, target=""):
    """Build one complete §16 hypothesis from one observation."""
    eligible = _main_eligible(raw)
    grade = _cap_veracity(compute_veracity([observation]).grade, honeypot)

    p = _p(raw)
    if getattr(honeypot, "level", None) == "high":
        factor = float(getattr(honeypot, "p_multiplier", 1.0) or 1.0)
        p = {k: v * factor for k, v in p.items()}
    p = {k: min(1.0, max(0.0, v)) for k, v in p.items()}

    hypothesis: Hypothesis = {
        "id": observation.id,
        "class": str(raw.get("class") or "B"),
        "source": observation.source,
        "target": str(raw.get("target") or ip),
        "proto": str(raw.get("proto") or "tcp"),
        "role": str(raw.get("role") or "unknown"),
        "evidence": [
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
        ],
        "hypothesis": str(
            raw.get("hypothesis")
            or f"observation {observation.id} may indicate an internal crossing"
        ),
        "assumptions": list(raw.get("assumptions") or []),
        "refuted_by": str(
            raw.get("refuted_by")
            or "a direct lab re-check contradicts the observation"
        ),
        "safe_check": str(
            raw.get("safe_check") or "single read-only check from the isolated lab"
        ),
        "command": str(raw.get("command") or f"nc -vz {ip} 22"),
        "needs_env": "direct",
        "p": p,
        "confidence": str(raw.get("confidence") or "low"),
        "veracity": grade,
        "interest": _interest(raw, honeypot, target),
        "interest_inputs": _interest_inputs(raw, honeypot, target),
        "cost": dict(raw.get("cost") or {"packets": 0}),
        "blast_radius": str(raw.get("blast_radius") or "low"),
        "requires": list(raw.get("requires") or []),
        "requires_satisfied": not raw.get("requires"),
        "order": index,
        "status": "proposed",
        "reasoning": _reasoning(raw, observation, stamp),
        "tier": "main" if eligible else "candidate",
        # Partition/render inputs (not part of the §16 TypedDict).
        "has_direct_observation": bool(raw.get("has_direct_observation")),
        "heuristic_only": bool(raw.get("heuristic_only")),
        "alternatives_unresolved": int(raw.get("alternatives_unresolved", 0) or 0),
        "signal": raw.get("signal"),
        "kind": observation.kind,
        "declared": str(raw.get("declared") or ""),
        "url": str(raw.get("url") or ""),
        "value": str(raw.get("value") or ""),
    }
    if not eligible:
        hypothesis["why_unverified"] = _why_unverified(raw, observation)
        hypothesis["promote_if"] = _promote_if(raw)
    return hypothesis


def run(url, *, machine, transport, fmt, color, brief=False, engagement=None,
        sources_transport=None, executor=None, noise="normal"):
    """Walk the state machine and return the RenderResult."""
    stamp = iso_z(machine.clock())
    machine.noise = noise
    extra = []
    degraded = []
    b_signals = []
    listener = getattr(machine, "listener", None)
    if listener is not None and getattr(listener, "note", ""):
        degraded.append(listener.note)

    machine._go("RECON_EXT")
    recon = None
    if hasattr(transport, "analyze"):
        ip = transport.resolve(url)
        machine._go("RESOLVE")
        raws = list(transport.analyze(url, ip))
        machine._go("CLASSIFY")
        b_signals = [str(r.get("id")) for r in raws if str(r.get("class")) == "B"]
        exposure = "unknown"
    else:
        pacing = None
        if pace.is_enabled(getattr(machine, "jitter", 0)):
            pacing = lambda: pace.wait(PASSIVE_WINDOW)
        stages = pipeline.collect(
            url,
            transport,
            sources_transport=sources_transport,
            executor=executor,
            pace=pacing,
        )
        degraded.extend(getattr(stages, "degraded", ()))
        if getattr(transport, "tls_probe", None) is False and getattr(transport, "chromium", False):
            degraded.append("cert SANs unavailable: TLS probe disabled (use --tls-probe)")
        machine.requests_passive = int(getattr(stages.recon, "requests", 0) or 0) + int(
            getattr(stages, "source_requests", 0) or 0
        )
        for page in getattr(stages.recon, "pages", ()):
            _note_host(machine, page.url)
        for host in getattr(stages, "source_hosts", ()):
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            machine.hosts.add(host)
        passive = set()
        for target in getattr(stages.recon, "internal_redirects", ()):
            host = urlsplit(target).hostname
            if host:
                passive.add(host)
        for finding in getattr(stages, "findings", ()):
            if finding.kind in ("internal_hostname", "staging_hostname"):
                passive.add(finding.value)
        machine.scope_passive = tuple(sorted(passive))
        recon = stages.recon
        # The passive phase has its own counter: --budget is about directed packets.
        b_signals = list(getattr(stages, "b_signals", ()))
        ip = stages.ip
        machine._go("RESOLVE")
        machine._go("CLASSIFY")
        exposure = str(getattr(stages.resolution, "verdict", "unknown"))
        raws = pipeline.raw_hypotheses(stages.findings, ip)
        internal_names = [
            finding.value
            for finding in getattr(stages, "findings", ())
            if finding.kind in ("internal_hostname", "staging_hostname")
        ]
        extra.extend(
            honeypot_signals.derive(
                stages.recon,
                internal_names,
                profile=getattr(machine, "profile", "onprem_ngfw"),
            )
        )

    machine._go("ANALYZE")

    observations = [_observation(raw, i, stamp) for i, raw in enumerate(raws)]
    honeypot = compute_honeypot(list(observations) + list(extra))

    hypotheses = [
        _hypothesis(raw, obs, ip, i, stamp, honeypot, url)
        for i, (raw, obs) in enumerate(zip(raws, observations))
    ]
    seen_ids = set()
    for hypothesis in hypotheses:
        base = hypothesis["id"]
        candidate = base
        suffix = 2
        while candidate in seen_ids:
            candidate = f"{base}-{suffix}"
            suffix += 1
        hypothesis["id"] = candidate
        seen_ids.add(candidate)
    for hypothesis in hypotheses:
        try:
            validate_hypothesis(hypothesis)
        except (ValidationError, KeyError, TypeError):
            # One bad row must not cost the report for every other row.
            hypothesis["tier"] = "candidate"
            hypothesis["why_unverified"] = "failed validation"
            hypothesis["promote_if"] = (
                "a direct observation once the row validates"
            )
            hypothesis["heuristic_only"] = True
    ordered = order_hypotheses([h for h in hypotheses if h.get("veracity") != "V0"])

    machine._go("PLAN")
    actions = _actions(ordered, machine)
    detail = ""
    if recon is not None:
        detail = (
            f" ({len(getattr(recon, 'pages', ()))} pages, "
            f"{len(getattr(recon, 'failed', ()))} fetch failures)"
        )
    if not machine.confirm or machine.budget <= 0:
        # enter_probe() jumps to SELECT without running its guard.
        detail = ""
        if recon is not None:
            detail = (
                f" ({len(recon.pages)} pages, {len(recon.failed)} fetch failures)"
            )
        guards.ensure_select_viable(ordered, machine.force, detail)
    machine.budget_total = declared_total(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
        role=_role(ordered),
    )
    machine.enter_probe(actions)
    if machine.state == "PROBE" and noise != "quiet":
        budget = _probe(actions, machine, ip, hypotheses, honeypot, url, transport, observations, degraded, recon)
        if getattr(machine, "scanports", False):
            _scan_ports(machine, ip, degraded, honeypot, budget=budget)
        if recon is not None and machine.open_ports:
            non_cdn = [port for port in machine.open_ports if port not in (80, 443, 8080, 8443)]
            if non_cdn:
                existing = [name for name, _, _ in getattr(stages.resolution, "evidence", ())]
                if "non_cdn_ports" not in existing:
                    exposure = str(resolve(existing + ["non_cdn_ports"]).verdict)
        ordered = order_hypotheses([h for h in hypotheses if h.get("veracity") != "V0"])
        guards.ensure_select_viable(ordered, machine.force, detail)
        machine.select(ordered)

    parts = partition(ordered)

    machine.packets = (
        int(getattr(machine, "requests_passive", 0) or 0)
        + int(getattr(machine, "requests_directed", 0) or 0)
        + int(getattr(machine, "port_packets", 0) or 0)
        + _target_probes(transport, url)
    )

    header = build_header(
        machine,
        url,
        ip,
        exposure,
        honeypot,
        engagement,
        main=parts.main,
        candidates=parts.candidates,
        client=_client_label(transport),
    )

    machine._go("REPORT")
    result = render(
        parts.main,
        parts.candidates,
        fmt=fmt,
        color=color,
        brief=brief,
        header=header,
        degraded=degraded,
    )
    machine.set_report(result)
    machine.exit()
    return result

def _actions(hypotheses, machine):
    """Port list plus gambles, every action carrying affects (SPEC §4)."""
    role = _role(hypotheses)
    ids = [hypothesis["id"] for hypothesis in hypotheses]
    plan = ports.build(
        _data("ports_by_role.yaml"),
        role,
        open_ports=getattr(machine, "open_ports", ()),
        confirm=machine.confirm,
    )
    actions = []
    for entry in plan.entries:
        action = {
            "id": f"probe-{entry.port}",
            "port": entry.port,
            "proto": entry.proto,
            "cost": entry.cost,
            "klass": entry.klass,
        }
        action["affects"] = _affects(action, hypotheses, ids)
        actions.append(action)
    if getattr(machine, "gambles", False):
        for gamble in gambles.gambles(getattr(machine, "profile", "cloud")):
            action = {"id": f"gamble-{gamble.kind}", "path": gamble.path}
            action["affects"] = _affects(action, hypotheses, ids)
            actions.append(action)
    return actions


def _affects(action, hypotheses, ids):
    """Which hypotheses an action can move; empty when it can move none (SPEC 4)."""
    if "port" in action:
        role = _port_role(action["port"])
        matched = [h["id"] for h in hypotheses if role and h.get("role") == role]
        if not matched:
            matched = [h["id"] for h in hypotheses if h.get("kind") in _HOST_KINDS]
        return matched
    else:
        return [h["id"] for h in hypotheses if h.get("kind") in _PATH_KINDS]
def _offscope(url, response, label, degraded, scope=()):
    """Name a redirect that left the target host or the declared scope."""
    before = urlsplit(url).hostname or ""
    landed = getattr(response, "url", "") or ""
    after = urlsplit(landed).hostname or ""
    if before and after and after != before:
        degraded.append(f"{label}: redirect off-scope to {after}")
        return True
    if landed and not covers(landed, scope):
        degraded.append(f"{label}: redirect off-scope to {after or landed}")
        return True
    return False


BODY_ANALYSIS_MAX = 256 * 1024


def _value_key(value):
    text = str(value or "").strip()
    if "://" in text:
        return (urlsplit(text).path or text).lower()
    return text.lower()


def _append_discovered(hypotheses, body, source, ip, honeypot, stamp="", target=""):
    """Analyze a confirmed response body and append the hypotheses it declares.

    The body was already fetched and confirmed, so this costs no packet. The new
    rows are candidates, with their reason, like any heuristic finding.
    """
    if not body:
        return 0
    host = urlsplit(target).hostname or ""
    siblings = (host,) if host else ()
    try:
        findings = pipeline.analyze(body[:BODY_ANALYSIS_MAX], source=source, siblings=siblings)
        raws = pipeline.raw_hypotheses(findings, ip)
    except Exception:  # noqa: BLE001 - a weird body is not a run failure
        return 0
    known = {
        (str(item.get("kind") or ""), _value_key(item.get("value")))
        for item in hypotheses
    }
    taken = {str(item.get("id") or "") for item in hypotheses}
    added = 0
    for raw in raws:
        key = (str(raw.get("kind") or ""), _value_key(raw.get("value")))
        if key in known:
            continue
        try:
            observation = _observation(raw, len(hypotheses), stamp)
            hypothesis = _hypothesis(
                raw, observation, ip, len(hypotheses), stamp, honeypot, target
            )
        except Exception:  # noqa: BLE001 - one bad row must not kill the discovery
            continue
        base = str(hypothesis.get("id") or "h-discovered")
        candidate = base
        suffix = 2
        while candidate in taken:
            candidate = f"{base}-{suffix}"
            suffix += 1
        hypothesis["id"] = candidate
        taken.add(candidate)
        known.add(key)
        hypotheses.append(hypothesis)
        added += 1
    return added


def _routes(hypotheses, machine, budget, transport, observations, honeypot, degraded, recon=None, target="", discovered=None):
    """Execute the path hypotheses: a 200 unlike the baseline confirms (SPEC 14)."""
    if transport is None:
        return 0
    if getattr(machine, "blocked", False):
        degraded.append("routes: skipped, target is blocking")
        return 0
    baseline = ""
    if recon is not None and getattr(recon, "not_found", None):
        baseline = _digest(recon.not_found[0].body)
    role = _role(hypotheses)
    hits = 0
    for index, hypothesis in enumerate(hypotheses):
        url = hypothesis.get("url")
        if not url or hypothesis.get("kind") not in ROUTE_KINDS:
            continue
        if target and _is_external(url, target):
            degraded.append(f"{hypothesis['id']}: external host, not probed")
            continue
        if not covers(url, getattr(machine, "scope", ())):
            host = urlsplit(url).hostname or ""
            if host and host in getattr(machine, "scope_passive", ()):
                degraded.append(f"{hypothesis['id']}: out of scope (read passively)")
            else:
                degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        admitted, _ = _admit(budget, machine.clock(), role)
        if not admitted:
            break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(url)
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            _note_host(machine, url)
        except Exception as exc:  # noqa: BLE001 - a dead route is not a run failure
            degraded.append(f"{hypothesis['id']}: {type(exc).__name__}")
            continue
        if _offscope(url, response, hypothesis["id"], degraded, getattr(machine, "scope", ())):
            continue
        if response.status == 404:
            matched = observations[index] if index < len(observations) else None
            if matched is not None:
                _regrade(hypothesis, matched, honeypot, refuted=True)
            degraded.append(f"{hypothesis['id']}: status 404")
            continue
        if response.status == 401:
            hits += 1
            _confirm({"affects": [hypothesis["id"]]}, machine, hypotheses, observations, honeypot)
            degraded.append(f"{hypothesis['id']}: status 401, exists behind auth")
            if discovered is not None and response.body:
                discovered.append((url, response.body))
            continue
        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{hypothesis['id']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if response.status >= 500 or not response.body:
            degraded.append(f"{hypothesis['id']}: status {response.status}")
            continue
        if response.status == 200 and baseline and _digest(response.body) == baseline:
            degraded.append(f"{hypothesis['id']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm({"affects": [hypothesis["id"]]}, machine, hypotheses, observations, honeypot)
        if discovered is not None and response.body:
            discovered.append((url, response.body))
    return hits


def _fetch(transport, url, follow=True):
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
        return budget.admit(now, role)


def _posture(hypotheses, machine, budget, transport, observations, honeypot, degraded, target=""):
    """The directed posture checks: one request each, only where it applies."""
    if getattr(machine, "blocked", False):
        degraded.append("posture: skipped, target is blocking")
        return 0
    hits = 0
    role = _role(hypotheses)
    for hypothesis in hypotheses:
        kind = hypothesis.get("kind")
        url = hypothesis.get("url")
        if kind not in ("https_redirect_absent", "ssrf_param") or not url:
            continue
        if target and _is_external(url, target):
            degraded.append(f"{hypothesis['id']}: external host, not probed")
            continue
        if not covers(url, getattr(machine, "scope", ())):
            degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        token = ""
        listener = getattr(machine, "listener", None)
        if kind == "ssrf_param" and listener is not None and not getattr(listener, "note", ""):
            token = secrets.token_hex(8)
            url = url.replace(f"https://{posture.SSRF_MARKER}/x", listener.url(token))
        elif kind == "ssrf_param" and listener is not None and getattr(listener, "note", ""):
            degraded.append(f"{hypothesis['id']}: listener degraded, reflection check only")
        try:
            baseline = ""
            if kind == "ssrf_param":
                admitted, _ = _admit(budget, machine.clock(), role)
                if not admitted:
                    break
                try:
                    baseline = (_fetch(transport, url.partition("?")[0]).body or "")[:4096]
                    machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
                except Exception:  # noqa: BLE001 - a missing baseline only weakens the check
                    pass
            admitted, _ = _admit(budget, machine.clock(), role)
            if not admitted:
                break
            pace.wait(getattr(machine, "jitter", 0))
            response = _fetch(transport, url, follow=kind != "https_redirect_absent")
        except Exception as exc:  # noqa: BLE001 - a dead check is not a run failure
            degraded.append(f"{hypothesis['id']}: {type(exc).__name__}")
            continue
        machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
        if not hasattr(machine, "hosts"):
            machine.hosts = set()
        _note_host(machine, url)
        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{hypothesis['id']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if kind == "https_redirect_absent":
            held = not posture.redirected_to_https(response)
        elif token:
            held = any(token in entry for entry in listener.seen)
        else:
            held = posture.ssrf_holds(response, baseline)
        if not held:
            why = "the target did not call back" if token else "the check did not hold"
            degraded.append(f"{hypothesis['id']}: {why}")
            continue
        if token and getattr(machine, "internal", ""):
            _timing_note(machine, transport, url, degraded)
        hits += 1
        _confirm({"affects": [hypothesis["id"]]}, machine, hypotheses, observations, honeypot)
    return hits


def _timing_note(machine, transport, url, degraded):
    """Two fetches through the same parameter: an internal host and a dead one."""
    internal = getattr(machine, "internal", "")
    base = url.partition("?next=")[0]
    times = {}
    for label, target in (
        ("internal", f"http://{internal}/"),
        ("dead", "http://10.255.255.1:9/"),
    ):
        start = machine.clock()
        try:
            _fetch(transport, f"{base}?next={target}")
        except Exception:  # noqa: BLE001 - a slow or dead target is the point
            pass
        machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
        times[label] = machine.clock() - start
    degraded.append(
        f"timing: {internal} answered in {times['internal'] * 1000:.0f} ms, "
        f"a dead address in {times['dead'] * 1000:.0f} ms"
    )


def _scan_ports(machine, ip, degraded, honeypot, budget=None):
    """The explicit surface sweep: the dmz list, inside the run's budget."""
    if getattr(machine, "blocked", False):
        degraded.append("scanports: skipped, target is blocking")
        return
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())
    if not role_ports:
        degraded.append("scanports: no dmz list")
        return
    entries = [
        ports.PortEntry(port=port, cost=1, klass=ports.klass(port), proto=ports.proto(port))
        for port in role_ports
    ]
    rng = getattr(machine, "rng", None) or random
    rng.shuffle(entries)
    timeout = float(getattr(machine, "scan_timeout", 2.0))
    if budget is None:
        profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
        budget = Budget(
            profile,
            confirm=machine.confirm,
            hard_cap=_hard_cap(machine),
            honeypot=getattr(honeypot, "level", "unknown"),
        )
    rate = float(getattr(machine, "scan_rate", 4.0) or 4.0)
    gap = 1.0 / rate if rate > 0 else 0.0
    pace_fn = (
        (lambda: pace.wait((gap * 0.5, gap * 1.5)))
        if (pace.is_enabled(getattr(machine, "jitter", 0)) and gap > 0)
        else None
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm,
        role="dmz", timeout=timeout, burst=False, pace=pace_fn,
    )
    opened = sorted(result.port for result in results if result.status == "open")
    filtered = [result.port for result in results if result.status == "filtered"]
    closed = [result.port for result in results if result.status == "closed"]
    skipped = [result.port for result in results if result.status == "skipped"]
    executed = [result for result in results if result.status != "skipped"]
    machine.port_packets = getattr(machine, "port_packets", 0) + len(executed)
    machine.spent = budget.used
    machine.admitted = budget.used
    if opened:
        machine.open_ports = tuple(
            sorted(set(getattr(machine, "open_ports", ())) | set(opened))
        )
    detail = f"scanports: {len(executed)} scanned, {len(opened)} open"
    if opened:
        detail += " (" + ", ".join(str(port) for port in opened) + ")"
    detail += f", {len(filtered)} filtered, {len(closed)} closed, {len(skipped)} skipped"
    degraded.append(detail)


def _probe(actions, machine, ip, hypotheses, honeypot, url="", transport=None, observations=(), degraded=None, recon=None):
    """Run the confirmed ports through one budget and mark what opened."""
    if getattr(machine, "scope", ()) and degraded is not None:
        degraded.append("scope: " + ",".join(machine.scope))
    skipped = [a for a in actions if "port" in a and not a.get("affects")]
    entries = [
        ports.PortEntry(
            port=action["port"],
            cost=int(action.get("cost", 1)),
            klass=str(action.get("klass", "web")),
            proto=action["proto"],
        )
        for action in actions
        if "port" in action and action.get("affects")
    ]
    profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
    budget = Budget(
        profile,
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    role = _role(hypotheses)
    machine.budget_total = budget.limit(role)
    if degraded is not None:
        degraded.extend(f"{a['id']}: no hypothesis it can change" for a in skipped)
    _posture(
        hypotheses, machine, budget, transport, observations, honeypot, degraded, target=url
    )
    discovered = []
    if not getattr(machine, "blocked", False):
        _routes(
            hypotheses, machine, budget, transport, observations, honeypot, degraded, recon, target=url,
            discovered=discovered,
        )
    results = ()
    if not getattr(machine, "blocked", False):
        results, _ = probe_connect.scan(
            entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
        )
    if not getattr(machine, "blocked", False):
        _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon, budget=budget, discovered=discovered)
    stamp = iso_z(machine.clock())
    discovered_count = 0
    for source_url, body in discovered:
        discovered_count += _append_discovered(hypotheses, body, source_url, ip, honeypot, stamp, url)
    if discovered_count and degraded is not None:
        degraded.append(f"discovered: {discovered_count} hypotheses from confirmed bodies")
    machine.spent = budget.used
    machine.admitted = budget.used
    executed = [result for result in results if result.status != "skipped"]
    machine.port_packets = len(executed)
    opened = {result.port for result in results if result.status == "open"}
    if opened:
        machine.open_ports = tuple(sorted(set(machine.open_ports) | opened))
    for action in actions:
        if action.get("port") in opened:
            _confirm(action, machine, hypotheses, observations, honeypot)
    return budget


def _digest(text):
    """Stable body fingerprint, so a catch-all cannot pass for a hit."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None, budget=None, discovered=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if getattr(machine, "blocked", False):
        degraded.append("gambles: skipped, target is blocking")
        return 0
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0
    if transport is None or not url:
        return 0
    degraded = [] if degraded is None else degraded
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    role = _role(hypotheses)
    hits = 0
    baseline = ""
    if recon is not None and getattr(recon, "not_found", None):
        baseline = _digest(recon.not_found[0].body)
    for action in actions:
        if "path" not in action:
            continue
        if budget is not None:
            admitted, _ = _admit(budget, machine.clock(), role)
            if not admitted:
                degraded.append("gambles: budget exhausted")
                break
        else:
            ceiling = None
            if getattr(machine, "budget_given", False):
                ceiling = int(getattr(machine, "budget", 0) or 0)
            if ceiling is not None and getattr(machine, "spent", 0) >= ceiling:
                degraded.append("gambles: budget exhausted")
                break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(urljoin(origin, action["path"]))
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            if budget is None:
                machine.spent = getattr(machine, "spent", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            _note_host(machine, urljoin(origin, action["path"]))
            if _offscope(urljoin(origin, action["path"]), response, action["path"], degraded, getattr(machine, "scope", ())):
                continue
        except Exception as exc:  # noqa: BLE001 - a dead gamble is not a run failure
            degraded.append(f"{action['path']}: {type(exc).__name__}")
            continue
        if response.status in (403, 429, 503):
            machine.rejections = getattr(machine, "rejections", 0) + 1
            degraded.append(
                f"{action['path']}: status {response.status}, may be a WAF or an ACL"
            )
            if machine.rejections >= 2:
                machine.blocked = True
                degraded.append(f"blocked: {machine.rejections} consecutive rejections")
                break
            continue
        machine.rejections = 0
        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue
        if baseline and _digest(response.body) == baseline:
            degraded.append(f"{action['path']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm(action, machine, hypotheses, observations, honeypot)
        if discovered is not None and response.body:
            discovered.append((urljoin(origin, action["path"]), response.body))
    return hits


def _confirm(action, machine, hypotheses, observations, honeypot):
    """Mark the affected evidence and re-grade it."""
    for index, hypothesis in enumerate(hypotheses):
        if hypothesis["id"] not in action.get("affects", ()):
            continue
        evidence = hypothesis.get("evidence") or []
        if evidence:
            evidence[0]["executed"] = True
        if index < len(observations):
            _regrade(hypothesis, observations[index], honeypot)


def _observation_from_evidence(entry):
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
    )
    inputs = dict(hypothesis.get("interest_inputs") or {})
    inputs["has_direct_observation"] = True
    inputs["honeypot"] = getattr(honeypot, "level", "unknown")
    hypothesis["interest"] = compute_interest(inputs)
    hypothesis["interest_inputs"] = inputs
    hypothesis["has_direct_observation"] = True
    hypothesis["heuristic_only"] = False
    hypothesis["alternatives_unresolved"] = 0
    if _main_eligible(hypothesis):
        hypothesis["tier"] = "main"
        hypothesis.pop("why_unverified", None)
        hypothesis.pop("promote_if", None)
    if refuted:
        hypothesis["tier"] = "candidate"
        hypothesis.setdefault("why_unverified", "the check refuted it")
        hypothesis.setdefault("promote_if", "a later run answers 200 from the lab")

def _reasoning(raw, observation, stamp):
    """SPEC §17: facts observed, inference with its bridge, and the questions."""
    inference = list(raw.get("inference") or [])[:2]
    label = raw.get("label") or observation.kind
    if not inference:
        inference = [f"the {label} seen at the edge may repeat behind the DMZ"]
    change = raw.get("what_would_change_it") or {
        "downgrade": "the command returns 404 from the lab",
        "upgrade": "the command returns 200 with the same body as the edge",
    }
    questions = list(raw.get("open_questions") or [])
    if not questions:
        questions = [f"confirm {label} from the lab"]
    return {
        "observed": [
            {
                "kind": "fact",
                "text": str(
                    raw.get("observation") or raw.get("hypothesis") or observation.id
                ),
                "src": observation.source,
                "timestamp": stamp,
            }
        ],
        "inference": inference,
        "bridging_assumption": raw.get("bridging_assumption")
        or "the DMZ service shares its deployment with the internal one",
        "bridge_strength": raw.get("bridge_strength") or "medium",
        "what_would_change_it": dict(change),
        "open_questions": questions,
    }
