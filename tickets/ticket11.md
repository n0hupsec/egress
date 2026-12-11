# Ticket 11 — puertos por rol y set de apuestas

SPEC: §13, §14
Tier: P1
Depends on: 10

## Allowed paths
egress/plan/ports.py, egress/plan/gambles.py, data/ports_by_role.yaml,
tests/test_ports.py, tests/test_gambles.py

## Contract
1. `data/ports_by_role.yaml` es curado, fechado y versionado.
2. El rol selecciona la lista; el interés la ordena dentro de su clase.
3. Orden por clase: puertas, luego servicios que filtran sin auth, luego web trivial y
   UDP al final, que además solo entra con --confirm.
4. Un puerto ya abierto cuesta 0 y va en primera posición.
5. Rol unknown devuelve 6 puertos y usa la lista de unknown.
6. --syn marca el método; por defecto --connect.
7. Gambles: /.git/HEAD, /.env y backup.zip; gamble_budget 3 en onprem_ngfw y 0 en cloud;
   interés alto, blast bajo y fuera del cómputo de la lista de puertos.

## Acceptance
1. Cada rol devuelve exactamente su lista del fichero.
2. unknown devuelve 6 y son los de unknown.
3. Un puerto ya abierto sube a la primera posición con coste 0.
4. UDP va al final y desaparece sin --confirm.
5. Una puerta va antes que un servicio y un servicio antes que web.
6. --syn deja el método en syn; sin él, connect.
7. Los gambles son 3 con onprem_ngfw y 0 con cloud.
8. Los gambles declaran que no consumen presupuesto de puertos.