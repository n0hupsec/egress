# egress — SPEC
version: 3.1
frozen: 2026-12-11
hash: 3c4491698a5a10ef838dde8e139f7f919dbbd0731c721a33e4a72f7fd1809a49

## §1 Objetivo
CLI en Python para auditorías de caja negra sobre una DMZ. Entrada: UNA URL. Salida: dos
listas ordenadas, fundamentadas y falsables de hipótesis de cruce hacia la red interna,
probadas después por un humano, aisladas, desde un laboratorio. La herramienta aconseja;
nunca explota.

## §2 No objetivos
Sin intentos de autenticación. Sin explotación. Sin túnel. Sin persistencia en el objetivo.
Sin staging de shell en v1. Sin dashboard. Sin binarios empaquetados. Sin multi-host.
Sin Windows. Sin barridos de rango. Sin nuclei completo. Sin fuerza bruta.

## §3 Barra de calidad (no negociable)
## §3 Barra de calidad (no negociable)
- Todo elemento MAIN tiene >=1 observación directa y ninguna alternativa sin descartar.
- Evidencia solo heurística en MAIN es error de validación.
- Todo elemento MAIN se ejecuta con un comando, desde otro entorno.
- Dos avisos de confianza, independientes entre sí:
  - "main list thin, review candidates" si MAIN < 3 y hay candidatas (§23).
  - "low-confidence run" si MAIN / total < 0.3 con total > 0.
- CANDIDATES no cuentan para cobertura. Se juzga por precisión de MAIN, no por longitud.
## §4 Barra de eficiencia
- Ningún paquete sin una decisión que pueda cambiar. Toda acción PROBE declara
  `affects: [ids]`; sin affects no se planifica.
- Si dos acciones dan la misma información, se conserva la más barata.
- ~70% del valor está en RECON_EXT y ANALYZE offline. El sondeo confirma, no descubre.

## §5 Runtime
Root en la máquina del auditor (E_NOT_ROOT en INIT). Objetivo: el host resuelto desde la
URL. SO_BINDTODEVICE con verificación de interfaz y ruta (E_NO_ROUTE). Artefactos en
directorio 0750.

## §5.x Mapeo de códigos de salida
| clase                | exit | significado                                  |
| (ninguna)            | 0    | éxito; solo si se emitió informe, o con --help |
| E_GENERIC / sin fila | 1    | error no clasificado                         |
| (uso)                | 2    | uso: argparse, esquema de URL, --format      |
| E_NOT_ROOT           | 3    | INIT sin root                                |
| E_NO_ROUTE           | 4    | INIT sin iface usable o sin ruta por defecto |
| E_SELECT_EMPTY       | 5    | SELECT sin viables y sin --force             |
| E_NO_REPORT          | 6    | EXIT sin informe                             |
| E_PARTITION          | 7    | partición inválida                           |
| E_OBSERVE_WINDOW     | 8    | invariante roto: PROBE antes de OBSERVE_HOST |
| (reservado)          | 9-63 | futuro                                       |
| (reservado)          | 64+  | extensión local del auditor                  |
Reglas: códigos estables, no se renumeran ni se reutilizan; 0 exige informe salvo
--help; 2 es de argparse y no se intercepta, para que un script distinga uso de
entorno; el informe va a stdout y solo el informe, el error a stderr en una línea,
sin tracebacks; añadir una subclase obliga a añadir su fila; E_OBSERVE_WINDOW va a
8 porque es fallo de cableado.

## §6 Máquina de estados
INIT -> RECON_EXT -> RESOLVE -> CLASSIFY -> OBSERVE_HOST -> ANALYZE -> PLAN -> PROBE ->
SELECT -> REPORT -> EXIT
Guardas: PROBE antes de la guarda => E_OBSERVE_WINDOW. SELECT con cero viables y sin
--force => E_SELECT_EMPTY. EXIT sin informe => E_NO_REPORT. panic() desde cualquier
estado revierte y cierra. Por defecto report-only; --confirm habilita PROBE.

## §7 RECON_EXT (0-2 paquetes)
Cero paquetes: API de crt.sh, DNS (A/AAAA/CNAME/MX/TXT/NS/SOA), ASN, WHOIS,
Wayback/CDX, gau, waybackurls, GitHub por dominio y framework, índices con clave.
Como visitante (máx 2; preferir activo estático conocido a la raíz): robots.txt
(capturando Disallow), sitemap.xml, security.txt, humans.txt, /.well-known/, hash de
favicon, página 404, cadena TLS, cabeceras.
Se siguen redirecciones; redirección a otro dominio queda fuera de alcance (se reporta,
no se sondea).
Se rankean TODOS los subdominios por interés; 20 en pantalla, --all para el resto. Son
inteligencia, no objetivos; se promueven solo con --target. Dedupe por huella de
aplicación (favicon + título + firma de cabeceras), uno por clúster, anotando tamaño.

## §8 ANALYZE (offline, cero paquetes)
Solo sobre HTML/JS en caché: hostnames internos y de staging, bases de API, rutas de
endpoint, sourceMappingURL y source maps, comentarios HTML y TODOs con rutas, secretos
candidatos, tokens de verificación TXT, includes de SPF, rutas en Disallow.
Kinds: js_endpoint, api_base, html_comment, sourcemap, secret_candidate, txt_token,
spf_include, disallowed_path. Todo alimenta interés y open_questions.

## §9 Endurecimiento de fuentes
secret_candidate: prefijo conocido (AKIA, sk_, ghp_, AIza) O entropía alta, Y token de
contexto (api|token|key|secret), Y no placeholder (xxx, your_key, changeme, example).
js_endpoint: ruta/host bien formado Y no ruta de librería (node_modules, polyfill,
cdn.jsdelivr, webpack).
internal_hostname: sin punto, o .local/.corp/.lan, o RFC1918, o dominio hermano descubierto.
name_hint o rDNS solos nunca promueven. Banner o versión solos nunca promueven sin firma
de configuración.

## §10 RESOLVE
Puntúa señales de origen (A directo a datacenter, SAN del cert en la IP, misma app por IP,
puertos no-CDN abiertos, AAAA no proxificada, subdominios no proxificados, histórico DNS)
contra señales de borde (CNAME a CDN, ASN de CDN, cf-ray/x-akamai/x-cache, página de borde
por IP). Probabilidad con evidencia por señal. Solo borde => se declara y la búsqueda de
origen pasa a ser conjunto de hipótesis propio.

## §11 CLASSIFY
A exige >=1 señal decisiva (ruta RFC1918 más allá de la subred local, o segunda interfaz
con dirección privada). B exige >=4 señales de B y cero de A. Resto: unknown, que emite
ambos entregables en ramas separadas, nunca mezcladas. Reevaluación al final de
OBSERVE_HOST; contradicción baja a unknown.

## §12 OBSERVE_HOST
Una invocación por lotes, delimitadores + base64. Rutas, interfaces, neigh, sockets,
resolv.conf, dominios de búsqueda, montajes, rDNS de vecinos internos. `id` inicial;
degradación por permisos.

## §13 Lista de puertos por rol
Fichero `data/ports_by_role.yaml`, curado, fechado, versionado. El rol selecciona, el
interés ordena. web 443/80/8443/8080/8000. mail 25/587/465/993. mgmt 22/3389/5985/623u/
161u. file 445/2049/21. db 6379/9200/3306/5432/1433. vpn 1194u/500u/4500u. unknown
22/443/80/445/3389/8080.
Puertas primero, luego servicios que filtran sin auth, luego web trivial, UDP al final
(solo --confirm). Puertos ya abiertos: coste 0 y primera posición. Rol unknown => 6 puertos.
Por defecto --connect; --syn solo bajo presión y marcado.

## §14 Set de apuestas
/.git/HEAD, /.env, backup.zip. gamble_budget: 3 en onprem_ngfw, 0 en cloud. Interés alto,
blast bajo, fuera del cómputo de la lista de puertos.

## §15 Presupuesto
opsec.yaml, perfiles cloud|onprem_ngfw. 10 paquetes por defecto, 30 con --confirm, 6 con
rol unknown. Máx 3 por ráfaga, mín 20 s entre ráfagas, máx 8 negativas por ventana de 60 s.
Tope duro configurable. Nunca se completa la lista por completitud.

## §16 Objeto hipótesis
id, class, source, target, proto, role, evidence[] (>=1, cada entrada {id, kind §8, weight decisive|supporting|exact, ruled_out, executed, source, source_strength, basis, signal}), hypothesis, assumptions[],
refuted_by, safe_check, command, needs_env, lab_setup (si != direct), p{via,service,cred}
(display, heurístico), confidence, veracity, interest, cost{}, blast_radius, requires[],
order, status, razonamiento, tier (main|candidate), why_unverified (solo candidata),
promote_if (solo candidata).
Se rechaza sin refuted_by, safe_check, command o evidence.

## §17 razonamiento
observed[] (hechos, máx 5, con src y timestamp), inference[] (máx 2), bridging_assumption,
bridge_strength, what_would_change_it{downgrade,upgrade}, open_questions[].
Se rechaza si observed contiene interpretación o si inference no tiene bridging_assumption.

## §18 Veracidad (solo existencia; signal NO influye)
decisive=3, supporting=1, coincidencia exacta=5, solo con ruled_out:true.
0 + decisivas ejecutadas => none. 0 + sin ejecutar => unknown. 1-2 => V1. 3-5 => V2.
>=6 => V3. V4 solo el auditor. Topes: solo inferencia => V2; fuente débil única => V1;
requires sin confirmar => V2; refuted => V0. Decae un nivel por ventana; se guarda
observed_at y se muestra antigüedad. Se guardan las entradas.

## §19 Interés (derivado, solo lectura)
base(puerto) x role_mult (jump/proxy/vpn 1.5, directory 1.6, web 1.0, printer/IoT 0.6)
+ name_hint (+15 c/u, tope +25) + signal (+20 preauth, si no +10) + pivot (+15)
+ criticality (+15) + intel_from_analyze (+5..+25) - blast(-10)
- honeypot(-20 high / -10 medium) - reach(-10 sin shell). Clamp 0-100.
Nunca >60 sin observación directa. La veracidad es puerta; el interés no la supera.

## §20 Orden (lexicográfico)
requires satisfecho -> veracidad -> interés -> p.via -> p.service -> p.cred.
blast_radius high al final. Empate total resuelto por id.
Cota de rachas por clase: racha_max(k) = ceil(n_k / (n_otros + 1)), con n_k el número de
elementos de la clase k y n_otros el del resto. Se aplica tras ordenar, conservando el
orden relativo dentro de la clase. Estable e idempotente. Con una sola clase no hay cota
efectiva. Sustituye a la regla anterior de "máx dos consecutivas".

## §21 Honeypot (SOLO el host de DMZ resuelto; nunca subdominios)
risk + verification. Decisivas solo sobre el objetivo elegido: clave de host SSH conocida
(clave Y KEX), catch-all 200 (3 rutas onprem, 1 cloud, comparando hash de cuerpo), conjunto
de puertos incongruente.
Apoyo: sin ETag/Last-Modified, latencia plana, autofirmado en prod, credenciales por
defecto, sin PTR/MX/SPF, sin cookies de sesión, tarpit.
Cada señal lleva explicación alternativa y cuenta solo con ruled_out:true.
Sin decisivas ejecutadas => unknown, nunca none. high topa el cruce a V2, p x0.6, topa
presupuesto. Nunca suprime.

## §22 XSS (estático, HTML/JS en caché)
login_panel / login_panel_xss_candidate / login_panel_xss_indicated (parámetro reflejado
sin escapar, valor en cadena JS o innerHTML, document.write con location.hash, CSP
ausente, autocomplete en contraseña). Solo "indicated" es verde. "Verified" solo el auditor.

## §23 Salida de dos listas
MAIN y CANDIDATES según §3. Las candidatas llevan why_unverified y promote_if, sin color,
ordenadas por interés. Tope 40 MAIN / 60 CANDIDATES; se declara truncamiento.
MAIN < 3 con candidatas no vacías => "main list thin, review candidates".

## §24 Formato
## §24 Formato
Inglés. Razonamiento visible por defecto; --brief colapsa razonamiento y suposiciones,
nunca el comando ni la marca [+].
Cabecera obligatoria en md y json: target con IP resuelta, perfil, presupuesto consumido
y total, paquetes emitidos, estimación de rastro forense, topología con sus ramas, nivel
de honeypot, marca temporal, engagement si existe y los avisos de confianza aplicables.
Verde SOLO en MAIN con observación directa y (señal o interés >=60), siempre con [+].
--format json|md. --no-color. --engagement <ref> opcional.
El comando va en bloque de código de cuatro espacios, precedido de línea en blanco y con
prefijo "$ "; el consumidor lo quita al copiar.
## §25 No funcionales
Tests unitarios sobre fixtures capturadas, sin red. Integración opt-in. THIRD-PARTY.md con
binarios y licencias. doctor verifica binarios, interfaz y matriz de degradación. httpx
siempre con -duc. GPLv3. Sin dependencias Python injustificadas.

## §26 Estructura
egress/{cli.py,state.py,guards.py,errors.py,model/,collect/reads/,collect/probes/,analyze/,
infer/,adapters/,plan/,report/,safety/}, data/, tests/fixtures/

## §27 Inmutabilidad
SPEC.md y tickets/ bajo CODEOWNERS. main protegida, sin push directo, aprobaciones
obsoletas descartadas. spec.hash verificado en CI. PR de código que toque SPEC.md o
tickets/ falla. Cambio de spec solo con etiqueta spec-change y actualización de hash.
TRACE.md es bidireccional y obligatorio.