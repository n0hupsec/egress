# Ticket 07b — lecturas reales de OBSERVE_HOST

SPEC: §12
Tier: P1
Depends on: 07a

## Allowed paths
egress/collect/reads/, tests/test_reads.py, tests/test_reads_parse.py,
tests/fixtures/reads_*.txt

## Contract
1. Una sola invocación por lotes: script POSIX por stdin, delimitador de apertura por
   lectura y bloque en base64 hasta el delimitador de cierre.
2. Lecturas: rutas, interfaces, neigh, sockets, resolv.conf, dominios de búsqueda,
   montajes, rDNS de vecinos internos, e `id` inicial.
3. Cada lectura se parsea a estructuras tipadas; una lectura que falla no aborta el lote,
   se anota como degradada.
4. Degradación por permisos: sin root se pierden las lecturas que lo exigen y se marcan
   como degradadas, nunca como vacías.
5. El transporte es inyectable; los tests corren sobre fixtures capturadas, sin red.

## Acceptance
1. Ida y vuelta en base64: un payload que contenga los delimitadores no rompe el encuadre.
2. Cada lectura tiene su parser y su test con fixture.
3. Lectura que falla produce entrada degradada, no excepción.
4. Sin root, `sockets` y `neigh` quedan degradadas y `id` sigue saliendo.
5. Un vecino se resuelve a rDNS solo si es RFC1918 o del dominio de búsqueda; el resto
   queda sin nombre.
6. `id` va siempre la primera; su ausencia degrada el lote completo.