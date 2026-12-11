# Ticket 07a — CLI skeleton and wiring, fake transport

SPEC: §4, §5.x, §6, §16, §20, §23, §24
Tier: P1
Depends on: 01a, 02, 05a, 05b, 06
Blocks: 07b

## Goal
The binary accepts a URL and emits a report end to end without touching the
network, so 07b has a place to plug real readings into. The state machine stops
being a library nobody calls and becomes the path the report actually takes.

## Allowed paths
egress/cli.py, egress/app.py, tests/test_cli_e2e.py,
tests/fixtures/e2e_transport.py, tests/fixtures/e2e_observations.json

## Contract
1. argparse con URL posicional; flags --confirm, --force, --all, --format
   {md,json} (md), --no-color, --budget N (10), --profile {cloud,onprem_ngfw}
   (onprem_ngfw), --transport {fake,real} (fake), --ref.
2. main(argv) -> int. Sin print: salida por render y un único sys.stdout.write.
3. --confirm, --force y --budget van a Machine. --profile y --ref solo se guardan.
4. URL debe empezar por http:// o https://; si no, uso (2).
5. run(url, *, machine, transport, fmt, color) recorre la máquina de estados.
6. Transporte con resolve(url)->str y analyze(url,ip)->list[dict]. El falso va en
   tests/fixtures y devuelve IP fija más cuatro observaciones: una decisiva
   directa, dos de apoyo y una solo heurística.
7. Hipótesis por Hypothesis, validate, order, partition, render, en ese orden.
   Nada se añade a MAIN ni a CANDIDATES a mano.
8. El informe sale sin --confirm; report-only es el camino por defecto.
9. Los EgressError se capturan y se mapean por §5.x; mensaje a stderr, una línea.
10. Códigos exactos de §5.x. --help sale con 0.
11. Sin red y sin sleep; root, iface y ruta por el stub de conftest.

## Acceptance
1. `python -m egress.cli <https://dmz.example`> sale con 0 e imprime MAIN y
   CANDIDATES. 2. El ítem con observación directa va en verde con [+]. 3. El
   heurístico va en CANDIDATES con why_unverified y promote_if. 4. --format json
   parsea y conserva ambos. 5. --no-color sin ESC y con [+]. 6. --budget 0
   --confirm sale con 0 y emite informe. 7. URL sin esquema y --format xml salen
   con 2. 8. Cada código 3-8 forzado, con su exit exacto, stderr de una línea y
   stdout sin traceback. 9. --format json con E_NO_ROUTE: exit 4, stdout vacío.
   10. --help sale con 0 sin informe. 11. grep de "print(" en cli.py da 0.

## Out of scope
Transporte real, lecturas reales, contabilidad de presupuesto, comportamiento de
perfil, --all más allá de pasarlo, empaquetado y entry point.

## Notes
--all se acepta e ignora con una línea en el docstring. El transporte falso es
doble de test: nada bajo egress/ importa de tests/.
