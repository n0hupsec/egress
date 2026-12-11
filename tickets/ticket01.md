# 01 — model + veracidad + validación
Scope: modelo de Observation, cálculo de veracidad por regla, validación del objeto
hipótesis con sus rechazos.
Allowed paths: egress/model/, egress/plan/validate.py, tests/test_veracity.py,
tests/test_validate.py, tests/fixtures/veracity_*.json
Out of scope: interés, orden, red, informe.
Fixtures: veracity_signals.json (pares señal/grado), veracity_caps.json (un caso por tope),
veracity_unknown.json (sin decisivas ejecutadas), validate_missing.json (un caso por campo
obligatorio ausente), validate_reasoning.json (observed con interpretación; inference sin
puente).
Acceptance criteria:
- [ ] decisive=3, supporting=1, exacto=5, solo con ruled_out:true
- [ ] 0 + decisivas ejecutadas => none; 0 + sin ejecutar => unknown
- [ ] 1-2 => V1, 3-5 => V2, >=6 => V3
- [ ] topes: inferencia sola => V2; fuente débil => V1; requires sin confirmar => V2; refuted => V0
- [ ] la herramienta nunca asigna V4
- [ ] se guardan las entradas, no solo el grado
- [ ] rechazo si falta refuted_by, safe_check, command o evidence
- [ ] rechazo si observed lleva interpretación o inference no tiene puente