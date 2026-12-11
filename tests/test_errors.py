"""Fix 5 — errors are defined in one place with a stable code per class.

CI and the operator branch on .code; a stray EgressError subclass defined
elsewhere, or a drift between name and code, must fail here.
"""
import re
from pathlib import Path

# Import every egress module so all EgressError subclasses are registered.
import egress.errors as errors  # noqa: F401
import egress.guards  # noqa: F401
import egress.plan.validate  # noqa: F401
import egress.report.partition  # noqa: F401
import egress.state  # noqa: F401
from egress.errors import EgressError

EGRESS_DIR = Path(__file__).resolve().parent.parent / "egress"


def _all_subclasses(cls):
    seen = set()
    stack = list(cls.__subclasses__())
    while stack:
        c = stack.pop()
        if c not in seen:
            seen.add(c)
            stack.extend(c.__subclasses__())
    return seen


def test_all_egress_errors_defined_in_errors_module():
    for sub in _all_subclasses(EgressError):
        assert sub.__module__ == "egress.errors", (
            f"{sub.__name__} is defined in {sub.__module__}, not egress.errors"
        )


def test_no_egresserror_subclass_declared_outside_errors_py():
    pattern = re.compile(r"class\s+\w+\s*\([^)]*EgressError[^)]*\)")
    offenders = []
    for path in EGRESS_DIR.rglob("*.py"):
        if path.name == "errors.py":
            continue
        if pattern.search(path.read_text(encoding="utf-8")):
            offenders.append(str(path))
    assert not offenders, f"EgressError subclass declared outside errors.py: {offenders}"


def test_each_subclass_has_a_stable_non_generic_code():
    for sub in _all_subclasses(EgressError):
        assert sub.code, f"{sub.__name__} has no code"
        assert sub.code != "E_GENERIC", f"{sub.__name__} must override E_GENERIC"
        if sub.__name__.startswith("E_"):
            assert sub.code == sub.__name__, f"{sub.__name__}.code == {sub.code!r}"
    # PartitionError keeps the English name but a stable E_PARTITION code.
    from egress.errors import PartitionError
    assert PartitionError.code == "E_PARTITION"


def test_egresserror_base_is_generic_and_never_raised():
    assert EgressError().code == "E_GENERIC"
    # EgressError is never instantiated/raised directly outside errors.py.
    for path in EGRESS_DIR.rglob("*.py"):
        if path.name == "errors.py":
            continue
        assert "EgressError(" not in path.read_text(encoding="utf-8"), path


def test_partition_error_is_only_re_exported():
    from egress.report.partition import PartitionError
    assert PartitionError.__module__ == "egress.errors"
