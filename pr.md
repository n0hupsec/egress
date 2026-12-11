## Qué

- Cabecera forense construida desde estado real de la máquina (`machine.budget`, `packets`, topología, honeypot): en md por encima de `MAIN`, en json bajo el bloque `header`.
- Avisos de main corto y de baja confianza, con los textos y el orden de la spec.
- `--brief` aceptado por el parser e implementado en render: conserva el bloque de comando y el marcador `[+]`, omite la línea de hipótesis.
- Timestamp desde `machine.clock()`, sin constante congelada.
- Topología desconocida deja las dos ramas en la cabecera.
- Honeypot alto escala `p` y topa la veracidad en V2.

## Pruebas

- `py -3 -m pytest -q` -> 305 passed
- `.\tools\verify.ps1 -Branch main` -> exit 0

## Tickets

Cierra 07a.