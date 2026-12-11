# Ticket 16 — empaquetado y validacion en laboratorio

SPEC: §25
Tier: P2
Depends on: 15

## Allowed paths
pyproject.toml, LICENSE, LAB.md, tests/test_packaging.py

## Contract
1. pyproject con metadatos, suelo de Python, licencia GPL-3.0-or-later y script de consola
   `egress = egress.cli:main`.
2. Sin dependencias de runtime: la herramienta es stdlib y binarios externos.
3. LICENSE con el aviso de la GPLv3.
4. LAB.md con la checklist de validacion en una DMZ real: preparacion, captura, criterios
   de aceptacion, que invalida la corrida y registro.
5. Un test comprueba el script, las dependencias, el suelo de Python y la licencia.

## Acceptance
1. pyproject parsea y declara el script de consola.
2. La lista de dependencias de runtime esta vacia.
3. requires-python no baja de 3.11.
4. La licencia declarada es GPL-3.0-or-later.
5. LICENSE nombra la GNU General Public License.
6. LAB.md contiene las cinco secciones.