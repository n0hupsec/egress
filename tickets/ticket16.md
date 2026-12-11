# Ticket 16 — packaging and lab validation

SPEC: §25
Tier: P2
Depends on: 15

## Allowed paths
pyproject.toml, LICENSE, LAB.md, tests/test_packaging.py

## Contract
1. pyproject with metadata, Python floor, GPL-3.0-or-later licence and the console script
   `egress = egress.cli:main`.
2. No runtime dependencies: the tool is stdlib plus external binaries.
3. LICENSE with the GPLv3 notice.
4. LAB.md with the validation checklist on a real DMZ: preparation, capture, acceptance
   criteria, what invalidates the run and the record.
5. A test checks the script, the dependencies, the Python floor and the licence.

## Acceptance
1. pyproject parses and declares the console script.
2. The runtime dependency list is empty.
3. requires-python does not go below 3.11.
4. The declared licence is GPL-3.0-or-later.
5. LICENSE names the GNU General Public License.
6. LAB.md contains the five sections.