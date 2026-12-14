"""State machine (SPEC §6).

INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> OBSERVE_HOST -> ANALYZE -> PLAN ->
PROBE -> SELECT -> REPORT -> EXIT

Report-only by default; --confirm enables PROBE. Budget 0 at PROBE jumps to SELECT
(it does not abort). panic() from any state reverts and closes. The clock is
injectable so tests never sleep.
"""
import copy
import time
import time

from egress import guards

# Traffic that already left cannot be undone by a revert (SPEC 6).
_SURVIVES_PANIC = frozenset({
    "spent", "admitted", "packets", "requests_passive", "requests_directed",
    "hosts", "open_ports",
})

STATES = [
    "INIT", "RECON_EXT", "RESOLVE", "CLASSIFY", "OBSERVE_HOST", "ANALYZE",
    "PLAN", "PROBE", "SELECT", "REPORT", "EXIT",
]


class Machine:
    def __init__(self, *, confirm=False, force=False, budget=10, clock=None,
                 is_root=None, iface=None, has_route=None, syn=False, all_ports=False):
        # None resolves from reality (SPEC §5); tests stub the resolvers.
        self.iface = guards.ensure_runtime(is_root, iface, has_route)  # E_NOT_ROOT / E_NO_ROUTE
        self.clock = clock if clock is not None else time.time
        self.confirm = confirm
        self.force = force
        self.budget = budget
        self.spent = 0
        self.admitted = 0
        self.syn = syn
        self.all_ports = all_ports
        self.open_ports = ()
        self.packets = 0
        self.requests_passive = 0
        self.requests_directed = 0
        self.hosts = set()
        self.state = "INIT"
        self.report = None
        self.observe_window = False
        self.closed = False
        self.panicked = False
        self.timeline = []
        # Snapshot of the initial attribute values; panic() restores from it so a
        # newly added mutable attribute is reverted without editing panic().
        self._snapshot = {
            k: copy.deepcopy(v) for k, v in self.__dict__.items() if k != "_snapshot"
        }

    def _go(self, state: str) -> None:
        self.state = state
        self.timeline.append((state, self.clock()))

    def observe_host(self) -> None:
        self._go("OBSERVE_HOST")
        self.observe_window = True  # opens the guard for PROBE

    def enter_probe(self, actions=()):  # noqa: B008 - default empty is fine
        guards.ensure_observe_window(self.observe_window)  # E_OBSERVE_WINDOW
        scheduled = guards.schedule_probes(list(actions))  # affects rule (SPEC §4)
        if not self.confirm or self.budget <= 0:
            # report-only, or no budget: jump to SELECT, never abort
            self._go("SELECT")
            return {"state": self.state, "scheduled": scheduled, "probed": False}
        self._go("PROBE")
        return {"state": self.state, "scheduled": scheduled, "probed": True}

    def select(self, viable):
        guards.ensure_select_viable(list(viable), self.force)  # E_SELECT_EMPTY
        self._go("SELECT")
        return self.state

    def set_report(self, report) -> None:
        self.report = report

    def exit(self):
        guards.ensure_report(self.report)  # E_NO_REPORT
        self._go("EXIT")
        self.closed = True
        return self.state

    def panic(self):
        """Revert and close, from any state.

        Every mutable attribute is restored from the construction snapshot (so new
        attributes are handled automatically), except the append-only timeline,
        which records ("PANIC", origin_state, t). Idempotent: a second panic adds
        no entry and does not change closed.
        """
        if self.panicked:
            return self.state
        origin = self.state
        for key, value in self._snapshot.items():
            if key == "timeline" or key in _SURVIVES_PANIC:
                continue  # append-only audit log
            setattr(self, key, copy.deepcopy(value))
        self.timeline.append(("PANIC", origin, self.clock()))
        self.panicked = True
        self.closed = True
        self.state = "INIT"
        return self.state
