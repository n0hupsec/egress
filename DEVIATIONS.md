# Divergencias conocidas

Ledger entre SPEC/tickets y código. Cada fila abierta lleva dirección, fichero y PR.
Una fila sale de aquí solo con su test en verde.

## Abiertas

| # | Divergencia | Fuente | Dir | PR |
|---|---|---|---|---|

## Cerradas

- Floor 3.11 sin probar, dos PEP 701 — `79e6c6a`.
- `Set-Cookie` perdida y partida por comas — `79e6c6a`.
- `--budget` default 10 anulando `--confirm` — `79e6c6a`.
- UDP del rol vpn con clase filter y probado con TCP — `79e6c6a`.
- Subred conectada decidiendo topología A — `79e6c6a`.
- `refuted` sin cablear; V0 inalcanzable — `79e6c6a`.
- `panic()` perdiendo el tráfico ya emitido — `79e6c6a`.
- ARP vacía como "unparsable" — `79e6c6a`.
- `endswith` sin frontera, fila `original` de CDX, `urlsplit` hostil — `79e6c6a`.
- Esquema CVE sin rangos ni sufijo de letra — `79e6c6a`.
- Filas de decisión de §3, §18, §20 y §25 — `47a3eeb`.
- `data/` fuera del paquete, invisible en el wheel — `79e6c6a`.
- `--transport fake` cargando un fichero de `tests/` — `4839ec1`.
- `https_redirect_absent` evaluada sobre la respuesta ya seguida — `356011b`.
- `ssrf_param` confirmando por reflexión — `356011b`.

- Rutas que acaban en otro host confirmando — `f64f64b`.
- `catch_all` con umbral fijo de 3 — `322e0e5`.
- `getent hosts` como alcanzabilidad — `322e0e5`.
- Etiquetas en español en `resolve.py` — `322e0e5`.
- `introduced` sin distinguir backports — `322e0e5`.
- `js_endpoint` capturando regex literales, puertos y hosts de mentira - `4bc1fc5`.
- Host ajeno descartado en bloque, perdiendo APIs reales - `4bc1fc5`.
- Filtro de prefijos tirando endpoints reales como `/users` - `4bc1fc5`.
- Fragmentos de ruta sueltos en lugar de la URL entera - `4bc1fc5`.
- El burst del perfil cortando el sondeo de rutas - `9ac7f43`.
- 401 y 403 descartando la ruta en vez de confirmarla - `9ac7f43`.
- Identificadores de 16 y 17 caracteres contados como secreto - `217ad6c`.
- Alcance del encargo sin declarar: `--scope` con hosts, sufijos y CIDR, y lo de fuera no se toca - `ab8011d`.
- El cruce DMZ a interna no se medía: `--listen` con token y callback - `39777ca`.
- DMZ a APP sin medir: `--internal` publica los tiempos contra un host interno y contra uno muerto - `d18d49f`.

## Falsos positivos

- `_interest` no descarta `target`: lo aplica.
- `raw_hypotheses` deduplica por valor: por id.
- `src` siempre es la raíz: `leaks`, `posture` y `cve` usan `page.url`.
- `catch_all` invierte el criterio: distingue fallback de catch-all.
- `order.py` ordena por número de puerto: no, lexicográfico.
- `Machine.admitted` nunca se incrementa: se asigna en `app.py:568`.




