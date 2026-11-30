"""State machine (SPEC §6).

INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> OBSERVE_HOST -> ANALYZE -> PLAN ->
PROBE -> SELECT -> REPORT -> EXIT

Report-only by default; --confirm enables PROBE. Budget 0 at PROBE jumps to SELECT
(it does not abort). panic() from any state reverts and closes. The clock is
injectable so tests never sleep.
"""
from egress import guards

STATES = [
    "INIT", "RECON_EXT", "RESOLVE", "CLASSIFY", "OBSERVE_HOST", "ANALYZE",
    "PLAN", "PROBE", "SELECT", "REPORT", "EXIT",
]


class Machine:
    def __init__(self, *, confirm=False, force=False, budget=10, clock=None,
                 is_root=True, iface="eth0", has_route=True):
        guards.ensure_runtime(is_root, iface, has_route)  # E_NOT_ROOT / E_NO_ROUTE
        self.clock = clock if clock is not None else (lambda: 0.0)
        self.confirm = confirm
        self.force = force
        self.budget = budget
        self._init = {"confirm": confirm, "force": force, "budget": budget}
        self.state = "INIT"
        self.report = None
        self.observe_window = False
        self.closed = False
        self.panicked = False
        self.timeline = []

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
        """Revert and close, from any state."""
        self.panicked = True
        self.observe_window = False
        self.report = None
        self.confirm = self._init["confirm"]
        self.force = self._init["force"]
        self.budget = self._init["budget"]
        self.timeline.append(("PANIC", self.clock()))
        self.state = "INIT"  # reverted
        self.closed = True
        return self.state
