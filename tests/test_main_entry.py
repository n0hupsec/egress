"""The package runs as a module, not only through the installed script."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_module_entry_point_prints_usage():
    result = subprocess.run(
        [sys.executable, "-m", "egress", "--help"], capture_output=True, cwd=ROOT
    )
    assert result.returncode == 0
    assert b"usage" in result.stdout.lower()
