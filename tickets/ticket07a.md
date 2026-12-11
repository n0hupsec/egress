# Ticket 07a — CLI skeleton, header and wiring, fake transport

SPEC: §3, §4, §5.x, §6, §16, §20, §23, §24
Tier: P1
Depends on: 01a, 02, 05a, 05b, 06
Blocks: 07b

## Goal
El binario acepta una URL y emite un informe completo sin tocar la red. La máquina de
estados deja de ser una librería que nadie llama.

## Allowed paths
egress/cli.py, egress/app.py, egress/report/header.py, egress/report/render.py,
tests/test_cli_e2e.py, tests/test_header.py,
tests/fixtures/e2e_transport.py, tests/fixtures/e2e_observations.json

## Contract
1. argparse con URL posicional; --confirm, --force, --all, --brief, --format {md,json}
   (md), --no-color, --budget N (10), --profile {cloud,onprem_ngfw} (onprem_ngfw),
   --transport {fake,real} (fake), --engagement.
2. main(argv) -> int. Sin print: render y un único sys.stdout.write.
3. --confirm, --force y --budget van a Machine. --profile, --engagement y --brief solo
   se pasan al informe.
4. URL debe empezar por http:// o https://; si no, uso (2).
5. run(url, *, machine, transport, fmt, color, brief, engagement) recorre los estados.
6. Transporte con resolve(url)->str y analyze(url,ip)->list[dict]. El falso devuelve IP
   fija más cuatro observaciones: una decisiva directa, dos de apoyo, una heurística.
7. Hipótesis por Hypothesis, validate, order, partition, render, en ese orden.
8. El informe sale sin --confirm; report-only es el defecto.
9. header.build_header(machine, target, ip, topology, honeypot, engagement) -> dict con
   todos los campos de §24, incluidos los dos avisos de §3 y la estimación forense
   (paquetes <= budget/2 => "<5%", <= budget => "<10%", si no ">=10%").
10. render(..., brief=..., header=...) pinta la cabecera y, con brief, omite razonamiento
    y suposiciones.
11. Los EgressError se mapean por §5.x; stderr una línea; stdout solo el informe.
12. Sin red y sin sleep; root, iface y ruta por el stub de conftest.

## Acceptance
1. Ejecución por defecto: exit 0, cabecera con los campos de §24, MAIN y CANDIDATES.
2. El ítem con observación directa va en verde con [+]; el heurístico en CANDIDATES con
   why_unverified y promote_if.
3. --format json parsea, lleva la cabecera y conserva ambos campos de la candidata.
4. --brief omite la línea de hipótesis y mantiene el comando.
5. --no-color sin ESC y con [+].
6. --budget 0 --confirm sale con 0 y emite informe.
7. URL sin esquema y --format xml salen con 2.
8. Cada código 3-8 forzado: exit exacto, stderr de una línea, stdout sin traceback.
9. --format json con E_NO_ROUTE: exit 4, stdout vacío.
10. --help sale con 0 sin informe.
11. grep de "print(" en cli.py da 0.
12. Cabecera con MAIN 3 de total 10: aparece "low-confidence run". Con MAIN 2 y una
    candidata: aparece "main list thin".

## Out of scope
Transporte real, lecturas, contabilidad de presupuesto, comportamiento de perfil,
--all más allá de pasarlo, empaquetado.

## Notes
--all se acepta e ignora con una línea en el docstring.
