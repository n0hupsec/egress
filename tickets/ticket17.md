# Ticket 17 — fuentes pasivas externas

SPEC: §7, §9
Tier: P1
Depends on: 10

## Allowed paths
egress/collect/sources.py, tests/test_sources.py, tests/fixtures/sources_*.json,
tests/fixtures/sources_*.txt

## Contract
1. Cada fuente pasiva es una funcion con transporte inyectable: crt.sh, Wayback/CDX y
   GitHub por dominio.
2. gau y waybackurls se invocan por un ejecutor inyectable; su ausencia degrada la fuente
   sin romper el resto.
3. Toda URL y todo host se normalizan y se deduplican por host y ruta.
4. Las fuentes pasivas no consumen paquetes.
5. Un fallo de fuente se anota con su motivo y no aborta las demas.
6. Lo recolectado pasa por el endurecimiento de §9 antes de convertirse en hallazgo.

## Acceptance
1. Cada fuente parsea su fixture y devuelve hostnames y rutas.
2. Las URLs se deduplican por host y ruta.
3. Un fallo de fuente queda anotado y las demas siguen.
4. Sin gau ni waybackurls, la fuente queda degradada y no lanza.
5. Ninguna fuente incrementa el contador de paquetes.
6. Un hostname publico se descarta por el endurecimiento; uno interno pasa.