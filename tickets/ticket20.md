# Ticket 20 — senales de honeypot desde datos recogidos

SPEC: §21
Tier: P1
Depends on: 18

## Allowed paths
egress/infer/honeypot_signals.py, egress/app.py, tests/test_honeypot_signals.py

## Contract
1. Las senales se derivan de lo ya recogido: cuerpos de las rutas visitadas, cabeceras y
   PTR de los vecinos.
2. Un catch-all exige al menos tres cuerpos identicos para ser decisivo; con dos es apoyo.
3. Cada senal lleva explicacion y explicacion alternativa.
4. Solo cuentan con `ruled_out` verdadero, como el resto del modelo.
5. Sin datos suficientes no se inventan senales.
6. Las senales se suman a las observaciones antes de calcular el nivel.

## Acceptance
1. Tres cuerpos identicos dan una senal decisiva ejecutada.
2. Dos cuerpos identicos dan solo apoyo.
3. Cuerpos distintos no dan catch-all.
4. Vecinos sin PTR dan apoyo; con PTR, ninguno.
5. Toda senal trae explicacion y alternativa.
6. Sin paginas ni vecinos, la lista queda vacia.