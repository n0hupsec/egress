"""Application wiring for ticket 07a (SPEC §6, §11, §16, §18, §19, §20, §21, §23, §24).

run(url, *, machine, transport, fmt, color, brief, engagement) walks the state
machine end to end:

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
from concurrent.futures import ThreadPoolExecutor
import secrets
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from egress import guards, pipeline
from egress.analyze import posture
from egress.plan import gambles, ports
from egress.collect.probes import connect as probe_connect
from egress.collect import pace, reads as reads_mod, transport
from egress.infer import honeypot_signals, topology_signals
from egress.plan.budget import Budget, load_profile
from egress.plan.scope import covers
from egress.infer.topology import classify_topology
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
POSTURE_BUDGET = 2
SCAN_WORKERS = 4
SCAN_WINDOW = (0.02, 0.08)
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


def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False):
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
                    profile=impersonate or "chrome",
                    user_agent=user_agent,
                    referer=referer,
                    proxy=proxy,
                    iface=iface,
                    ca_bundle=ca_bundle,
                    insecure=insecure,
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
    """A high honeypot caps the crossing at V2 (SPEC §21)."""
    if getattr(honeypot, "level", None) != "high":
        return grade
    if _VERACITY_RANK.get(grade, 0) > _VERACITY_RANK["V2"]:
        return "V2"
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
    return compute_interest(_interest_inputs(raw, honeypot))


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
        "url": str(raw.get("url") or ""),
        "value": str(raw.get("value") or ""),
    }
    if not eligible:
        hypothesis["why_unverified"] = _why_unverified(raw, observation)
        hypothesis["promote_if"] = _promote_if(raw)
    return hypothesis


def run(url, *, machine, transport, fmt, color, brief=False, engagement=None, reads=None, rdns_resolver=None,
        sources_transport=None, executor=None, noise="normal"):
    """Walk the state machine and return the RenderResult."""
    stamp = iso_z(machine.clock())
    machine.noise = noise
    extra = []
    degraded = []
    b_signals = []

    machine._go("RECON_EXT")
    recon = None
    if hasattr(transport, "analyze"):
        ip = transport.resolve(url)
        machine._go("RESOLVE")
        raws = list(transport.analyze(url, ip))
        machine._go("CLASSIFY")
        b_signals = [str(r.get("id")) for r in raws if str(r.get("class")) == "B"]
        topology = classify_topology([], b_signals)
    else:
        window = getattr(machine, "jitter", 0)
        high = window[1] if isinstance(window, (tuple, list)) else window
        pacing = None
        if high and float(high) > 0:
            pacing = lambda: pace.wait(PASSIVE_WINDOW)
        stages = pipeline.collect(
            url,
            transport,
            sources_transport=sources_transport,
            executor=executor,
            pace=pacing,
        )
        machine.requests_passive = int(getattr(stages.recon, "requests", 0) or 0)
        for page in getattr(stages.recon, "pages", ()):
            machine.hosts.add(urlsplit(page.url).hostname or "")
        recon = stages.recon
        # The passive phase has its own counter: --budget is about directed packets.
        b_signals = list(getattr(stages, "b_signals", ()))
        ip = stages.ip
        machine._go("RESOLVE")
        machine._go("CLASSIFY")
        topology = stages.topology
        raws = pipeline.raw_hypotheses(stages.findings, ip)
        extra.extend(honeypot_signals.derive(stages.recon, profile=getattr(machine, "profile", "onprem_ngfw")))

    machine.observe_host()
    if reads is not None:
        observed, batch = _observe(reads, machine, rdns_resolver, extra)
        raws.extend(observed)
        a_signals = topology_signals.a_signals(batch)
        if a_signals:
            topology = classify_topology(a_signals, b_signals)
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
    machine.budget_total = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    ).total(_role(ordered))
    machine.enter_probe(actions)
    if machine.state == "PROBE" and noise != "quiet":
        _probe(actions, machine, ip, hypotheses, honeypot, url, transport, observations, degraded, recon)
        if getattr(machine, "scanports", False):
            _scan_ports(machine, ip, degraded, honeypot)
        ordered = order_hypotheses([h for h in hypotheses if h.get("veracity") != "V0"])
        guards.ensure_select_viable(ordered, machine.force, detail)
        machine.select(ordered)

    parts = partition(ordered)

    header = build_header(
        machine,
        url,
        ip,
        topology,
        honeypot,
        engagement,
        main=parts.main,
        candidates=parts.candidates,
        degraded=degraded,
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
        syn=getattr(machine, "syn", False),
        all_ports=getattr(machine, "all_ports", False),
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


def _routes(hypotheses, machine, budget, transport, observations, honeypot, degraded, recon=None):
    """Execute the path hypotheses: a 200 unlike the baseline confirms (SPEC 14)."""
    if transport is None:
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
        if not covers(url, getattr(machine, "scope", ())):
            degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        admitted, _ = budget.admit(machine.clock(), role)
        if not admitted:
            break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(url)
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            machine.hosts.add(urlsplit(url).hostname or "")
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
            continue
        if response.status == 403:
            degraded.append(
                f"{hypothesis['id']}: status 403, may be a WAF or an ACL"
            )
            continue
        if response.status >= 500 or not response.body:
            degraded.append(f"{hypothesis['id']}: status {response.status}")
            continue
        if response.status == 200 and baseline and _digest(response.body) == baseline:
            degraded.append(f"{hypothesis['id']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm({"affects": [hypothesis["id"]]}, machine, hypotheses, observations, honeypot)
    return hits


def _fetch(transport, url, follow=True):
    """Call with follow when the transport takes it; doubles may not."""
    if follow:
        return transport(url)
    try:
        return transport(url, follow=False)
    except TypeError:
        return transport(url)


def _posture(hypotheses, machine, budget, transport, observations, honeypot, degraded):
    """The directed posture checks: one request each, only where it applies."""
    hits = 0
    role = _role(hypotheses)
    for hypothesis in hypotheses:
        kind = hypothesis.get("kind")
        url = hypothesis.get("url")
        if kind not in ("https_redirect_absent", "ssrf_param") or not url:
            continue
        if not covers(url, getattr(machine, "scope", ())):
            degraded.append(f"{hypothesis['id']}: out of scope")
            continue
        token = ""
        listener = getattr(machine, "listener", None)
        if kind == "ssrf_param" and listener is not None:
            token = secrets.token_hex(8)
            url = url.replace(f"https://{posture.SSRF_MARKER}/x", listener.url(token))
        try:
            baseline = ""
            if kind == "ssrf_param":
                admitted, _ = budget.admit(machine.clock(), role)
                if not admitted:
                    break
                try:
                    baseline = (_fetch(transport, url.partition("?")[0]).body or "")[:4096]
                    machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
                except Exception:  # noqa: BLE001 - a missing baseline only weakens the check
                    pass
            admitted, _ = budget.admit(machine.clock(), role)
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
        machine.hosts.add(urlsplit(url).hostname or "")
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
        ("dead", "http://192.0.2.1:9/"),
    ):
        start = time.monotonic()
        try:
            _fetch(transport, f"{base}?next={target}")
        except Exception:  # noqa: BLE001 - a slow or dead target is the point
            pass
        machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
        times[label] = time.monotonic() - start
    degraded.append(
        f"timing: {internal} answered in {times['internal'] * 1000:.0f} ms, "
        f"a dead address in {times['dead'] * 1000:.0f} ms"
    )


def _scan_ports(machine, ip, degraded, honeypot):
    """The explicit surface sweep: own list, own budget, three states."""
    role_ports = ports.load_roles(_data("ports_by_role.yaml")).get("dmz", ())
    if not role_ports:
        degraded.append("scanports: no dmz list")
        return
    entries = [
        ports.PortEntry(port=port, cost=1, klass=ports.klass(port), proto=ports.proto(port))
        for port in role_ports
    ]
    timeout = float(getattr(machine, "scan_timeout", 2.0))
    targets = [port for port in role_ports if ports.proto(port) == "tcp"]
    skipped = len(role_ports) - len(targets)

    def probe(port):
        return port, probe_connect.status(ip, port, timeout)

    window = getattr(machine, "jitter", 0)
    high = window[1] if isinstance(window, (tuple, list)) else window
    gap = SCAN_WINDOW if high and float(high) > 0 else (0.0, 0.0)
    with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
        futures = []
        for port in targets:
            pace.wait(gap)
            futures.append(pool.submit(probe, port))
        results = [future.result() for future in futures]
    opened = sorted(port for port, state in results if state == "open")
    filtered = [port for port, state in results if state == "filtered"]
    closed = [port for port, state in results if state == "closed"]
    machine.packets = getattr(machine, "packets", 0) + len(results)
    machine.spent = getattr(machine, "spent", 0) + len(results)
    if getattr(machine, "admitted", None) is not None:
        machine.admitted = int(machine.admitted) + len(results)
    if opened:
        machine.open_ports = tuple(
            sorted(set(getattr(machine, "open_ports", ())) | set(opened))
        )
    detail = f"scanports: {len(entries)} scanned, {len(opened)} open"
    if opened:
        detail += " (" + ", ".join(str(port) for port in opened) + ")"
    detail += f", {len(filtered)} filtered, {len(closed)} closed, {skipped} udp skipped"
    degraded.append(detail)


def _probe(actions, machine, ip, hypotheses, honeypot, url="", transport=None, observations=(), degraded=None, recon=None):
    """Run the confirmed ports through the budget and mark what opened."""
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
    budget = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    role = _role(hypotheses)
    if degraded is not None:
        degraded.extend(f"{a['id']}: no hypothesis it can change" for a in skipped)
    posture_cap = _hard_cap(machine)
    posture_budget = Budget(
        load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud")),
        confirm=machine.confirm,
        hard_cap=POSTURE_BUDGET if posture_cap is None else min(POSTURE_BUDGET, posture_cap),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    _posture(
        hypotheses, machine, posture_budget, transport, observations, honeypot, degraded
    )
    machine.spent += posture_budget.used
    profile = load_profile(_data("opsec.yaml"), getattr(machine, "profile", "cloud"))
    route_budget = Budget(
        replace(profile, burst=0, negatives=0),
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    _routes(
        hypotheses, machine, route_budget, transport, observations, honeypot, degraded, recon
    )
    machine.spent += route_budget.used
    budget = Budget(
        profile,
        confirm=machine.confirm,
        hard_cap=_hard_cap(machine),
        honeypot=getattr(honeypot, "level", "unknown"),
    )
    results, _ = probe_connect.scan(
        entries, ip, budget, clock=machine.clock, confirm=machine.confirm, role=role
    )
    machine.spent += budget.used
    machine.admitted = route_budget.used + budget.used + posture_budget.used
    _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon)
    executed = [result for result in results if result.status != "skipped"]
    machine.packets = (getattr(machine, "requests_passive", 0) + getattr(machine, "requests_directed", 0) + len(executed) + getattr(transport, "probes", 0))
    opened = {result.port for result in results if result.status == "open"}
    if opened:
        machine.open_ports = tuple(sorted(set(machine.open_ports) | opened))
    for action in actions:
        if action.get("port") in opened:
            _confirm(action, machine, hypotheses, observations, honeypot)


def _digest(text):
    """Stable body fingerprint, so a catch-all cannot pass for a hit."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _gambles(actions, machine, url, transport, hypotheses, observations, honeypot, degraded, recon=None):
    """The SPEC 14 betting set: paths that cost no budget and answer a lot."""
    if not covers(url, getattr(machine, "scope", ())):
        degraded.append("gambles: out of scope")
        return 0
    if transport is None or not url:
        return 0
    degraded = [] if degraded is None else degraded
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    ceiling = None
    if getattr(machine, "budget_given", False):
        ceiling = int(getattr(machine, "budget", 0) or 0)
    hits = 0
    baseline = ""
    if recon is not None and getattr(recon, "not_found", None):
        baseline = _digest(recon.not_found[0].body)
    for action in actions:
        if "path" not in action:
            continue
        if ceiling is not None and getattr(machine, "spent", 0) >= ceiling:
            degraded.append("gambles: budget exhausted")
            break
        try:
            pace.wait(getattr(machine, "jitter", 0))
            response = transport(urljoin(origin, action["path"]))
            machine.requests_directed = getattr(machine, "requests_directed", 0) + 1
            machine.spent = getattr(machine, "spent", 0) + 1
            if not hasattr(machine, "hosts"):
                machine.hosts = set()
            machine.hosts.add(urlsplit(urljoin(origin, action["path"])).hostname or "")
            if _offscope(urljoin(origin, action["path"]), response, action["path"], degraded):
                continue
        except Exception as exc:  # noqa: BLE001 - a dead gamble is not a run failure
            degraded.append(f"{action['path']}: {type(exc).__name__}")
            continue
        if response.status != 200 or not response.body:
            degraded.append(f"{action['path']}: status {response.status}")
            continue
        if baseline and _digest(response.body) == baseline:
            degraded.append(f"{action['path']}: catch-all 200, same body as the baseline")
            continue
        hits += 1
        _confirm(action, machine, hypotheses, observations, honeypot)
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
        )
    hypothesis["veracity"] = _cap_veracity(
        compute_veracity([confirmed], refuted=refuted).grade, honeypot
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

def _observe(reads, machine, resolver=None, extra=None):
    """Run the batch; return the rdns hypotheses and the batch itself."""
    batch = reads_mod.run(reads, privileged=bool(getattr(machine, "is_root", True)))
    neighbours = batch.value("neigh") or ()
    resolv = batch.value("resolv")
    listening = {
        entry.local_port
        for entry in (batch.value("sockets") or ())
        if entry.state == "0A"
    }
    machine.open_ports = tuple(
        sorted(set(getattr(machine, "open_ports", ())) | listening)
    )
    raws = []
    resolved = reads_mod.resolve_neighbours(neighbours, resolv, resolver=resolver)
    if extra is not None:
        signal = honeypot_signals.missing_ptr(resolved)
        if signal is not None:
            extra.append(signal)
    for neighbour in resolved:
        if not neighbour.name:
            continue
        raws.append({
            "id": f"h-rdns-{neighbour.ip}",
            "class": "A",
            "target": neighbour.ip,
            "kind": "rdns",
            "weight": "supporting",
            "ruled_out": False,
            "executed": False,
            "source_strength": "weak",
            "basis": "inference",
            "has_direct_observation": False,
            "heuristic_only": True,
            "source": "rdns",
            "hypothesis": f"internal neighbour with a name: {neighbour.name}",
            "observation": f"neighbour {neighbour.ip} -> {neighbour.name}",
            "command": pipeline.commands.for_kind("internal_hostname", value=neighbour.name),
            "p": {"via": 0.3, "service": 0.3, "cred": 0.2},
        })
    return raws, batch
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
