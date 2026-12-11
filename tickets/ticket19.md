# Ticket 19 — fuentes pasivas dentro de RECON_EXT

SPEC: §7
Tier: P1
Depends on: 17

## Allowed paths
egress/pipeline.py, egress/app.py, tests/test_pipeline_sources.py

## Contract
1. RECON_EXT lanza las fuentes pasivas antes del visitante y sin coste de paquetes.
2. El ejecutor es inyectable desde app.run; sin el, las herramientas quedan degradadas.
3. Los hostnames internos recolectados entran como hipotesis de clase A.
4. Un fallo de fuente no rompe la corrida.
5. El visitante sigue limitado a dos peticiones y corre despues.
6. Sin transporte de fuentes el comportamiento no cambia.

## Acceptance
1. Las fuentes se llaman antes que el visitante.
2. Sin ejecutor las herramientas quedan degradadas y no lanzan.
3. Un hostname interno recolectado produce una hipotesis A.
4. Una fuente que falla no impide el resto.
5. El visitante no pasa de dos peticiones.
6. Sin transporte de fuentes no hay llamadas extra.