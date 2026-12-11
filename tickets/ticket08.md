# Ticket 08 — motor de presupuesto y acciones PROBE

SPEC: §4, §15
Tier: P1
Depends on: 07b

## Allowed paths
egress/plan/budget.py, egress/plan/probe.py, data/opsec.yaml,
tests/test_budget.py, tests/test_probe.py, tests/fixtures/budget_*.yaml

## Contract
1. Perfiles cloud y onprem_ngfw en opsec.yaml, fechado y versionado.
2. Tope por perfil: 10 por defecto, 30 con --confirm, 6 con rol unknown, y un tope duro
   configurable que nunca se rebasa.
3. Máximo 3 acciones por ráfaga, mínimo 20 s entre ráfagas y máximo 8 negativas por
   ventana de 60 s.
4. Toda acción PROBE declara `affects: [ids]`; sin affects no se planifica.
5. Dos acciones que dan la misma información: se conserva la más barata.
6. Nunca se completa la lista por completitud: al agotar el tope se para.
7. Honeypot high topa el presupuesto a floor(0.6 x tope), mínimo 1.
8. Agotado el tope se declara el motivo, nunca se emite de más.

## Acceptance
1. cloud y onprem_ngfw dan 10; --confirm da 30; rol unknown da 6.
2. La cuarta acción de una ráfaga espera a la siguiente.
3. Menos de 20 s desde la última ráfaga rechaza la acción.
4. La novena negativa en 60 s rechaza la acción.
5. Acción sin affects se descarta con motivo.
6. Duplicado informativo conserva la más barata.
7. high deja el tope en 6 sobre un tope de 10.
8. Tope agotado no admite más acciones.