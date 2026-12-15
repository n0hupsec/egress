"""Typed results of the OBSERVE_HOST reads."""
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Identity:
    uid: int
    user: str
    gid: int


@dataclass(frozen=True)
class Route:
    iface: str
    destination: str
    gateway: str
    flags: int
    mask: str = ""


@dataclass(frozen=True)
class Iface:
    name: str
    up: bool
    mtu: int


@dataclass(frozen=True)
class Neighbour:
    ip: str
    mac: str
    iface: str
    flags: str
    name: Optional[str] = None


@dataclass(frozen=True)
class Socket:
    proto: str
    local: str
    local_port: int
    remote: str
    remote_port: int
    state: str


@dataclass(frozen=True)
class ResolvConf:
    nameservers: tuple
    search: tuple
    options: tuple


@dataclass(frozen=True)
class Mount:
    device: str
    path: str
    fstype: str
    options: str


@dataclass(frozen=True)
class ReadEntry:
    name: str
    ok: bool
    degraded: bool
    reason: str
    value: object = None


@dataclass(frozen=True)
class ReadBatch:
    entries: tuple
    identity_lost: bool = False

    def get(self, name):
        for entry in self.entries:
            if entry.name == name:
                return entry
        return None

    def value(self, name):
        entry = self.get(name)
        return entry.value if entry and entry.ok else None

    @property
    def degraded(self):
        return tuple(entry.name for entry in self.entries if entry.degraded)

    @property
    def complete(self):
        return not self.identity_lost and not self.degraded
