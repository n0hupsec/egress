# Ticket 21 — razonamiento poblado

SPEC: §17
Tier: P2
Depends on: 20

## Allowed paths
egress/app.py, tests/test_reasoning.py

## Contract
1. La inferencia sale del raw; sin ella se usa una por defecto basada en el kind, con
   maximo dos entradas.
2. Si hay inferencia, `bridging_assumption` es obligatorio; sin ella se usa un puente por
   defecto.
3. `what_would_change_it` lleva `downgrade` y `upgrade` no vacios.
4. `open_questions` sale del raw o de una pregunta por defecto.
5. `observed` sigue siendo solo hecho, con fuente y sello temporal.
6. Toda hipotesis generada pasa la validacion.

## Acceptance
1. Toda hipotesis generada trae inferencia no vacia.
2. La inferencia nunca pasa de dos entradas.
3. Toda inferencia viene con puente.
4. `downgrade` y `upgrade` no quedan vacios.
5. Siempre hay al menos una pregunta abierta.
6. La validacion acepta todas las hipotesis generadas.