# Ticket 14 — sondeo connect con presupuesto

SPEC: §13, §15, §18
Tier: P2
Depends on: 13

## Allowed paths
egress/collect/probes/, tests/test_probe_connect.py

## Contract
1. Sondeo TCP por connect con timeout configurable y funcion de conexion inyectable.
2. Resultado por puerto: open, closed o filtered, con coste consumido y marca de
   ejecutado.
3. UDP solo con confirm y marcado; sin confirm queda skipped.
4. Un puerto abierto produce una observacion directa ejecutada.
5. No se emite nada sin pasar por el presupuesto; al agotarse, el resto queda skipped.
6. El orden de entrada se conserva.
7. Los tests no abren red.

## Acceptance
1. open cuando la conexion establece, closed cuando rechaza, filtered cuando expira.
2. El orden se conserva y el presupuesto solo se consume en los emitidos.
3. Agotado el presupuesto, los restantes quedan skipped.
4. UDP sin confirm queda skipped; con confirm se intenta.
5. Un abierto produce observacion con executed en verdadero.
6. El timeout se pasa tal cual a la conexion.