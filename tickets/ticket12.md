# Ticket 12 — XSS estático sobre caché

SPEC: §22
Tier: P2
Depends on: 09

## Allowed paths
egress/analyze/xss.py, tests/test_xss.py, tests/fixtures/xss_*.html

## Contract
1. Solo estático, sobre HTML/JS ya en caché.
2. Niveles: login_panel, login_panel_xss_candidate, login_panel_xss_indicated.
3. Solo `indicated` es verde.
4. Señales: parámetro reflejado sin escapar, valor dentro de cadena JS o innerHTML,
   document.write con location.hash, CSP ausente y autocomplete en la contraseña.
5. `verified` solo lo asigna el auditor; la herramienta nunca lo devuelve.
6. Sin panel de login no hay hallazgo.

## Acceptance
1. Un formulario con campo de contraseña se detecta como login_panel.
2. Reflejo sin escapar más innerHTML asciende a indicated.
3. Una CSP presente impide indicated.
4. document.write con location.hash asciende a indicated.
5. autocomplete en la contraseña se reporta como señal.
6. Solo indicated marca verde.
7. Sin panel no hay hallazgo.
8. La herramienta nunca devuelve verified.