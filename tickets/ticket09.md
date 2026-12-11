# Ticket 09 — ANALYZE offline y endurecimiento de fuentes

SPEC: §8, §9
Tier: P1
Depends on: 07b

## Allowed paths
egress/analyze/, tests/test_analyze.py, tests/fixtures/analyze_*.html,
tests/fixtures/analyze_*.js, tests/fixtures/analyze_*.txt

## Contract
1. Solo sobre HTML/JS en caché, cero paquetes.
2. Extrae hostnames internos y de staging, bases de API, rutas de endpoint,
   sourceMappingURL y source maps, comentarios HTML y marcadores de pendiente con ruta,
   secretos candidatos, tokens de verificación TXT, includes de SPF y rutas en Disallow.
3. Kinds: js_endpoint, api_base, html_comment, sourcemap, secret_candidate, txt_token,
   spf_include, disallowed_path.
4. Todo alimenta interés y open_questions; nada promueve por sí solo.
5. secret_candidate exige prefijo conocido o entropía alta, Y token de contexto, Y no
   ser placeholder.
6. js_endpoint exige ruta o host bien formado y no ruta de librería.
7. internal_hostname exige sin punto, o .local/.corp/.lan, o RFC1918, o dominio hermano.
8. Un resultado se deduplica por kind y valor; el orden de salida es estable.

## Acceptance
1. Cada kind tiene su extractor y su fixture.
2. Un secreto con prefijo y contexto pasa; sin contexto no.
3. Un placeholder conocido se descarta.
4. Ruta de librería (node_modules, cdn.jsdelivr, webpack) se descarta como js_endpoint.
5. sourceMappingURL se extrae y su ruta se marca como sourcemap.
6. Un comentario con marcador de pendiente y ruta cuenta como html_comment con esa ruta.
7. Hostname RFC1918 y .local son internos; un dominio público no.
8. Dos apariciones del mismo valor dejan un solo resultado.