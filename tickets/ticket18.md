# Ticket 18 — lecturas y rDNS en OBSERVE_HOST

SPEC: §12
Tier: P2
Depends on: 07b, 13

## Allowed paths
egress/app.py, tests/test_app_rdns.py

## Contract
1. OBSERVE_HOST ejecuta el lote de lecturas solo si se le pasa un transporte de lecturas.
2. El lote se pide con privilegios segun `is_root`.
3. Solo los vecinos internos (RFC1918, link-local o dominio de busqueda) se resuelven.
4. Un nombre resuelto entra como hipotesis de clase A con su comando.
5. Un fallo de resolucion deja el vecino sin nombre y no rompe la corrida.
6. Sin lecturas, el comportamiento actual no cambia.

## Acceptance
1. Sin transporte de lecturas el lote no se ejecuta.
2. Con transporte se pide el lote exactamente una vez.
3. Un vecino privado resuelto produce una hipotesis A.
4. Un vecino publico no produce hipotesis.
5. Un resolvedor que falla deja el vecino sin nombre.
6. El lote se pide con privilegios iguales a `is_root`.