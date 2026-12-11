# Ticket 22 — real HTTP transport

SPEC: §7, §25
Tier: P1
Depends on: 10

## Allowed paths
egress/collect/transport.py, egress/app.py, egress/cli.py, verify.ps1, .gitignore,
tests/test_http_transport.py

## Contract
1. `HttpTransport` implementa el transporte con stdlib: sin dependencias nuevas.
2. Sigue redirecciones y devuelve la URL final, el estado, las cabeceras y el cuerpo.
3. Un error HTTP sigue siendo respuesta, no excepcion: el cuerpo y el estado se conservan.
4. Hay timeout configurable y tope de cuerpo.
5. La apertura es inyectable para que los tests no abran red.
6. El CLI pasa a `--transport real` por defecto y la puerta usa `fake` donde no hay red.

## Acceptance
1. Una respuesta normal devuelve estado, cabeceras y cuerpo.
2. La URL final es la de la redireccion, no la pedida.
3. Un 404 llega como respuesta con su estado.
4. El timeout se pasa a la apertura.
5. El cuerpo se corta en el tope.
6. El CLI resuelve `real` y `fake` a transportes distintos.