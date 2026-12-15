"""Port list by role, ordered by class (SPEC §13; ticket 11)."""
from dataclasses import dataclass

GATES = frozenset({22, 3389, 5985, 445, 21, 2049})
FILTERS = frozenset({6379, 9200, 3306, 5432, 1433, 25, 587, 465, 993})
WEB = frozenset({443, 80, 8443, 8080, 8000})
UDP = frozenset({623, 161, 1194, 500, 4500})
CLASS_ORDER = ("gate", "filter", "web", "udp")
CLASS_RANK = {name: index for index, name in enumerate(CLASS_ORDER)}
UNKNOWN_ROLE = "unknown"
UNKNOWN_COUNT = 6


@dataclass(frozen=True)
class PortEntry:
    port: int
    cost: int
    klass: str
    proto: str


@dataclass(frozen=True)
class PortPlan:
    entries: tuple
    method: str


def klass(port):
    if port in GATES:
        return "gate"
    if port in FILTERS:
        return "filter"
    if port in WEB:
        return "web"
    if port in UDP:
        return "udp"
    return "filter"


def proto(port):
    return "udp" if port in UDP else "tcp"


def load_roles(path):
    roles = {}
    inside = False
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            key, _, value = line.strip().partition(":")
            value = value.strip()
            if indent == 0:
                inside = key == "roles"
                continue
            if inside and value.startswith("["):
                items = [item.strip() for item in value.strip("[]").split(",")]
                roles[key] = tuple(int(item) for item in items if item)
    return roles


def load_role(path, role, all_ports=False):
    roles = load_roles(path)
    if role not in roles:
        role = UNKNOWN_ROLE
    ports = roles.get(role)
    if not ports:
        raise ValueError(f"unknown role: {role}")
    if role == UNKNOWN_ROLE and not all_ports:
        return ports[:UNKNOWN_COUNT]
    return ports


def order(ports, open_ports=()):
    opened = set(open_ports)
    entries = [
        PortEntry(
            port=port,
            cost=0 if port in opened else 1,
            klass=klass(port),
            proto=proto(port),
        )
        for port in ports
    ]
    ranked = list(enumerate(entries))
    ranked.sort(key=lambda pair: (pair[1].cost, CLASS_RANK[pair[1].klass], pair[0]))
    return tuple(entry for _, entry in ranked)


def build(path, role, *, open_ports=(), confirm=False, syn=False, all_ports=False):
    entries = order(load_role(path, role, all_ports), open_ports)
    if not confirm:
        entries = tuple(entry for entry in entries if entry.proto != "udp")
    return PortPlan(entries, "syn" if syn else "connect")
