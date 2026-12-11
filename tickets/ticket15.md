# Ticket 15 — sonda real en la etapa PROBE

SPEC: §13, §15, §18
Tier: P2
Depends on: 14

## Allowed paths
egress/app.py, tests/test_app_probe.py

## Contract
1. PROBE solo corre con --confirm; sin confirm el estado pasa directo a SELECT.
2. El presupuesto de la sonda se construye del perfil y del saldo actual; cada puerto
   emitido lo consume y nunca baja de cero.
3. Un puerto abierto marca `executed` en la primera evidencia de cada hipotesis afectada.
4. Un puerto cerrado no marca nada.
5. Una hipotesis no afectada no se marca.
6. El reloj es el de la maquina, nunca el del sistema.

## Acceptance
1. Sin confirm no hay sondeo y se llega a SELECT.
2. Con confirm se sondea y el saldo baja exactamente lo emitido.
3. Un abierto deja `executed` en verdadero en la evidencia afectada.
4. Un cerrado deja `executed` en falso.
5. Una hipotesis fuera de `affects` queda intacta.
6. El saldo nunca queda negativo.