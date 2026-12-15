"""The declared floor must import, not just parse on the author's machine."""
import importlib

import pytest


@pytest.mark.parametrize("module", ["egress.report.render", "egress.analyze.cve"])
def test_module_imports(module):
    assert importlib.import_module(module)
