[English](README.md) | **Español**

Un asesor de caja negra para rutas de salida de una DMZ. Le das una URL en el borde de la DMZ. Lee lo que el borde expone, lo convierte en hipótesis falsables sobre qué es alcanzable detrás, e imprime dos listas ordenadas: lo que la evidencia sostiene y lo que sigue siendo una suposición. Aconseja; nunca explota.

## Qué es esto, en palabras llanas

La web pública de una empresa vive en una DMZ: una red pequeña expuesta entre internet y la red interna. La pregunta que se hace un auditor es: desde fuera, ¿qué puedo aprender sobre lo que hay detrás de ese borde?

egress responde esa pregunta sin atacar nada. Le das una URL. Lee lo que el sitio ya publica — sus páginas, sus cabeceras, sus certificados, su robots.txt — y lo convierte en una lista de hipótesis: "esta ruta podría llegar a un servicio interno", "este nombre de host podría ser interno", "esta cookie podría estar mal acotada". Cada hipótesis viene con el motivo por el que aún no está probada y la comprobación exacta que la probaría.

La salida son dos listas:

- **MAIN**: lo que la evidencia sostiene de verdad. Cada fila se observó directamente.
- **CANDIDATES**: lo que sigue siendo una suposición. Cada fila dice por qué no está probada y qué la subiría.

La herramienta nunca explota, nunca se autentica, nunca hace fuerza bruta. Aconseja; un humano confirma desde un laboratorio aislado.

## Palabras que verás

- **DMZ**: la red expuesta entre internet y la red interna.
- **Borde**: la cara pública de la DMZ — el host y el puerto a los que apuntas la herramienta.
- **Hipótesis**: una afirmación falsable sobre qué podría ser alcanzable detrás del borde.
- **Veracidad**: cuánta evidencia respalda una hipótesis (V0 a V4).
- **Honeypot**: una señal de que el objetivo es un señuelo o una trampa.
- **Presupuesto**: el tope duro de cuántos paquetes puede enviar la fase dirigida.

## Dónde se ejecuta

Desde cualquier sitio que resuelva el objetivo: normalmente internet, una URL, sin credenciales.

Esa posición es el punto. La herramienta solo ve el borde, así que cada hipótesis sale de lo que el propio borde publica. No hace falta root y no se lee nada local, lo que también significa que tu propia red nunca puede confundirse con el objetivo.

No necesita sensor, agente, cuenta en la nube ni credenciales.

## Qué no hace

- No explota ni intenta autenticarse.
- No explota XSS; la comprobación estática se queda en "indicated".
- No captura tráfico ni lee el host local; cada lectura es una petición que hizo.
- No afirma alcanzabilidad que no observó. Todo lo no probado va a CANDIDATES con el motivo.

## Qué lee sin llamar

La mayor parte de lo que una DMZ te cuenta está en lo que ya envió. El visitante pide la página y los recursos que la página declara, y de ahí el analizador lee los orígenes que confía su `Content-Security-Policy`, su política CORS, el dominio de sus cookies, los nombres de backend en sus cabeceras de proxy, sus pistas `preconnect` y los formularios que envían a otro sitio. Los certificados dan sus SAN (en el cliente stdlib, o con `--tls-probe` en el impersonado), los redirects dan a dónde entrega el borde — un redirect a un host local se sigue y se analiza, uno público se nombra — y el marcado da sus comentarios, sourcemaps y bases de API.

Los estáticos que pediría un crawler también se piden, y ninguno es una sonda: `robots.txt`, `sitemap.xml`, `security.txt` y `humans.txt`. Sus rutas `Disallow`, sus entradas `loc` y las URLs de security.txt se leen como lo que el sitio declara sobre sí mismo.

Un `sitemapindex` se sigue un nivel, y el sitemap hijo ocupa uno de los cuatro huecos de estáticos, así que el techo pasivo no se mueve. Pasadas 200 entradas `loc` en un sitemap la lista se corta y el informe lo dice. Una ruta declarada se etiqueta con el estático que la declaró y pesa menos que una ruta que la página llama de verdad.

Sobre la misma página cacheada también puntúa la postura: qué cabeceras de seguridad faltan, si la página por defecto de fábrica sigue instalada, si un error vuelca una traza, si las cookies llevan `Secure` y `HttpOnly`, si un script externo tiene hash de integridad, si una página https sigue tirando de recursos http, y qué pide `WWW-Authenticate`. Una versión revelada se cruza con `egress/data/cves.json`, curado, fechado y offline, así que ninguna consulta sale de la máquina.

Las rutas de administración y los candidatos de inyección salen de esa misma página cacheada: una lista curada de rutas de panel (`/admin`, `/phpmyadmin`, `/manager`, `/console`) se reporta como endpoint en el origen objetivo, y cualquier formulario con un input con nombre o cualquier literal de URL con un parámetro de query se lista como candidato para prueba manual. Nunca se envía un payload.

Dos comprobaciones sí llaman, una vez cada una y solo cuando aplican: si la URL http redirige a https, y si un parámetro hace que el servidor pida una URL que se le entrega.

## Ruido

La fuerza bruta de rutas no es el trabajo; ffuf y gobuster lo hacen mejor. Lo que importa aquí es la huella, así que se publica en la cabecera y se limita dos veces: la fase pasiva son un puñado de peticiones, y la fase dirigida pasa por el presupuesto.

`--noise quiet` salta la fase dirigida entera. No se toca ni un puerto ni una ruta, todo queda como candidato, y la cabecera dice `noise: quiet` para que el informe declare qué contrato lo produjo. El defecto es `normal`.

`--scanports` es la única bandera que añade tráfico a propósito: barre la lista curada de puertos de DMZ (176 entradas, un comentario por servicio) dentro del mismo presupuesto que todo lo demás, exige `--confirm`, y marca el ritmo a `--scan-rate` sondas por segundo (4 por defecto). Un timeout reporta `filtered` en vez de `closed`. Está apagada por defecto porque es lo más ruidoso que puede hacer la herramienta.

`--gambles` ejecuta el conjunto de apuestas de SPEC 14 (`/.git/HEAD`, `/.env`, `/backup.zip`, `/actuator/env`, `/v2/api-docs`). Está apagada por defecto: esas rutas son lo primero que marca un WAF.

Cuando el objetivo empuja hacia atrás — dos respuestas 403, 429 o 503 seguidas — la fase dirigida se para y la cabecera dice `blocked: yes`. Un `Retry-After` numérico en 429 o 503 se respeta, con tope de 30 segundos.

[![Log de acceso de nginx del laboratorio: una sesión de navegador y una ejecución de egress](docs/docker-log.png)](docs/docker-log.png)
172.19.0.1 - - [16/Dec/2026:14:03:27 +0000] "GET /create-offer HTTP/1.1" 200 1010 "http://localhost:4200/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36" "-"

## Instalación

Python 3.11 o superior, y un comando:
pipx install .

`curl_cffi` y `cryptography` vienen con el paquete, así que el cliente de navegador, su handshake TLS y el lector de certificados están en la primera ejecución. En un Python de sistema que se niega a `pip install` fuera de un entorno virtual, que es el caso en Debian y Kali, `pipx` es el camino corto; un `python -m venv` más `pip install .` dentro funciona igual.

Ejecutar desde el árbol de fuentes sin instalar también funciona, pero el cliente cae al stdlib, que deja la huella TLS de Python detrás, y lo dice en stderr.
git clone https://github.com/n0hupsec/egress
cd egress
python3 -m egress --help

`--transport` es `real` por defecto. `--transport fake` cambia a un doble de fixture para tests y demos, que no necesita red.

## El modelo de confianza

Esta es la parte que merece la pena leer. egress no es un escáner que imprime todo lo que vio; es un modelo de decisión sobre evidencia, y la mayor parte del código existe para mantener lo no probado fuera de la parte alta del informe.

Cada hipótesis lleva una nota de veracidad:

| Nota | Significado |
| --- | --- |
| V0 | Refutada por una observación decisiva |
| V1 | Una fuente débil, o solo inferencia |
| V2 | Una observación decisiva, o dos o tres de apoyo |
| V3 | Dos observaciones decisivas, o seis de apoyo |
| V4 | Reservada al auditor; la herramienta nunca la asigna |

Las notas se topan, no se promedian, y solo se registra el tope que ata. Dos ausencias se distinguen a propósito: `none` es una comprobación decisiva que corrió y no encontró nada, `unknown` es una comprobación que nunca corrió. Colapsarlas es como los escáneres acaban mintiendo.

El informe se parte por lo que puede defender:

- **MAIN** exige una observación directa, cero alternativas sin resolver y nada de evidencia solo heurística. Una fila de MAIN se marca en verde `[+]` solo cuando además no tiene honeypot alto y tiene o bien una señal preauth o bien un interés de al menos 70.
- **CANDIDATES** es todo lo demás, y cada candidata tiene que llevar `why_unverified` y `promote_if`, la comprobación exacta que la subiría.

Un MAIN fino con candidatas presentes emite `main list thin, review candidates` en vez de rellenar. La herramienta prefiere mostrar tres hallazgos defendidos que treinta sin defender.

## Una ejecución real

El comando de abajo es reproducible: apunta a la propia página del autor, que lleva unos cuantos positivos deliberados, y no necesita laboratorio.
py -3.13 -m egress --transport real --format md --brief --no-sources --confirm --force --budget 30 --scope n0hupsec.github.io http://n0hupsec.github.io

El informe completo de una ejecución así está en [`reports/`](reports). Se abre con una tabla de una línea por hallazgo, luego el razonamiento y el comando detrás de cada fila.

Una fila se marca `[+]` cuando está defendida: una observación directa, sin honeypot alto y o bien una señal preauth o bien un interés de al menos 70. Cuando nada llega a ese listón el informe lo dice, y ese es el resultado honesto: una página que responde no prueba un cruce.

[![Salida de egress contra el host de laboratorio](docs/egress-result.png)](docs/egress-result.png)

_Lanzamiento real contra el host de laboratorio._

## Firma del cliente

Cada petición se identifica como un navegador, no como la herramienta. El cliente por defecto es `curl_cffi`, y su perfil lleva toda la identidad como un conjunto: User-Agent, orden de cabeceras, client hints y handshake. El defecto es el perfil de Chrome más nuevo que trae el `curl_cffi` instalado, que es Windows: en una DMZ la plataforma que destaca es la que no está, y una flota de oficina es Windows.

La herramienta añade solo `Referer` y `Cookie` — los dos campos que JA4H excluye del hash. Reenviar el resto en nuestro orden es lo que hace la firma híbrida, así que el perfil se encarga. Un `--user-agent` o `--language` explícito reemplaza el valor del perfil y la cabecera anota la brecha.

La cadena y los client hints se derivan del perfil en vez de copiarse de él: su major, el token de plataforma Windows, la lista de marcas `Sec-CH-UA` que Chromium calcula para ese major. `Sec-CH-UA-Platform` dice `"Windows"`, el arch es `x86`, la bitness `64` y la versión de plataforma es una de Windows 11, así que nada contradice la cadena. El handshake TLS y HTTP/2 de Chrome ha sido idéntico entre 152 y 154, así que el perfil solo tiene que ser de Chrome y la versión viaja donde se lee: un servidor puede distinguir 154 de un major posterior por las cadenas solas, no por el handshake. `--impersonate` acepta cualquier perfil que traiga la build; `none` cambia al cliente stdlib y deja la huella TLS de Python detrás.

La marca falsa y su orden se calculan del major, no se teclean, así que un salto de versión no puede dejar detrás una lista de marcas que ningún Chrome real envía. Cuando el `curl_cffi` instalado no trae ningún perfil de Chrome, el transporte cae a `chrome` y la cabecera lo registra.

Los certificados se leen del socket ya establecido en el cliente stdlib. En el cliente impersonado el probe TLS es opt-in (`--tls-probe`): un segundo handshake desde la misma IP con un JA3 distinto es un tell, así que está apagado por defecto y la cabecera dice `cert SANs unavailable: TLS probe disabled`. Con `--tls-probe` el informe conserva la evidencia de SAN a cambio de ese segundo handshake.

| Bandera | Efecto |
| --- | --- |
| `--user-agent TEXT` | el User-Agent enviado; un valor `Mozilla/` mantiene el juego de cabeceras de navegador, cualquier otro envía las cabeceras planas de auditor |
| `--referer URL` | un Referer en cada petición |
| `--language TEXT` | el Accept-Language enviado; el perfil decide por defecto |
| `--jitter WINDOW` | pausa antes de cada petición dirigida: `lognormal:M,S` (defecto `0.7,0.9`), `A-B` uniforme, `S` de cero a S, `0` lo apaga. Los assets pasivos usan 0.02-0.15 s |
| `--impersonate BROWSER` | el perfil de curl_cffi para el handshake y HTTP/2; el Chrome más nuevo por defecto, `none` fuerza el cliente stdlib |
| `--tls-probe` | lee el certificado del par con un segundo handshake; apagado por defecto |
| `--ca-bundle PATH` | un fichero PEM con la CA que firma los objetivos, para PKI interna |
| `--insecure` | sin verificación de certificados; la cabecera lo dice |

`EGRESS_USER_AGENT` fija el User-Agent sin repetir la bandera. La cabecera nombra el cliente y la política TLS, así que el informe nunca esconde qué huella dejó la ejecución.

## Presupuesto

Sondear es lo único que toca el objetivo, así que se limita dos veces.

| Límite | Defecto | Con `--confirm` |
| --- | --- | --- |
| Paquetes por ejecución | 10 | 30 |
| Paquetes, rol desconocido | 6 | 6 |
| Paquetes por ráfaga | 3 | 3 |
| Segundos entre ráfagas | 20 | 20 |
| Negativas por ventana | 8 | 8 |
| Ventana | 60 s | 60 s |

Una señal de honeypot alta multiplica el presupuesto de paquetes por 0.6 y topa el cruce en V2. `--budget N` es un techo duro sobre cada paquete dirigido: rutas, comprobaciones de postura y gambas cuentan todas contra él, y al motor se le entrega lo que queda, no el total. La fase pasiva lleva su propio contador y nunca se come la asignación dirigida. Presupuesto cero en PROBE salta a SELECT en vez de abortar.

La cabecera publica la huella en bandas graduadas de cada paquete que vio el objetivo (pasivo, dirigido y conexiones de puerto) contra ese techo: `<5%`, `<10%`, `<25%`, `<50%`, `<75%`, `<100%` o `100%`. Responde a una pregunta: cuánto rastro deja la ejecución para que un analista forense lo reconstruya. También publica `spent` (paquetes realmente enviados) y `blocked` (`yes` cuando el objetivo empujó hacia atrás).

Los números son un punto de partida elegido para una evaluación silenciosa, no una medición. Viven en `egress/data/opsec.yaml` y están pensados para editarse por encargo.

## Alcance y la prueba del cruce

`--scope` declara lo que el encargo permite: una lista separada por comas de hosts, sufijos con punto y CIDRs. Nada fuera de eso se toca: rutas, comprobaciones de postura y gambas se degradan como `out of scope` sin gastar un paquete. Un redirect a un host local (privado, sin punto o con sufijo privado) se sigue y se analiza con su propia fuente; un redirect a un host público se nombra y no se sondea. Sin alcance, todo está en alcance.

`--listen ADDR:PORT` abre un listener en el host auditor. La comprobación `ssrf_param` entonces entrega al objetivo `http://ADDR:PORT/<token>` en vez de un marcador muerto, y confirma solo cuando ese token vuelve. Eso es una petición que hizo el propio objetivo: la diferencia entre un reflejo y un cruce. `--listen-public HOST` fija el host al que el objetivo debe llamar; por defecto es la dirección de bind, que está mal cuando haces bind en `0.0.0.0`. Sin `--listen` la comprobación sigue siendo heurística y el informe lo dice.

`--internal ADDR:PORT` añade dos fetches cronometrados por el mismo parámetro, uno a la dirección interna y otro a `10.255.255.1` (una dirección privada que no responde). Ambos tiempos van a la cabecera como una línea `timing:`. Nada se confirma con ellos: una diferencia amplia es evidencia de que el host interno respondió desde el objetivo, y el auditor decide.

## Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Informe producido |
| 1 | Fallo no clasificado |
| 2 | Error de uso |
| 3 | Retirado: nunca se requiere root |
| 4 | Retirado: no hace falta ruta local |
| 5 | Nada viable en SELECT y sin `--force` |
| 6 | EXIT alcanzado sin informe |
| 7 | Fallo de partición |
| 8 | Retirado: no hay ventana de observación |

## Arquitectura

| Módulo | Responsabilidad |
| --- | --- |
| `collect/` | Fetching: transporte, visitante de recon, fuentes externas, lecturas locales |
| `collect/probes/` | Ejecutar una sonda sobre el cable |
| `analyze/` | Extracción offline de HTML y JS cacheados |
| `infer/` | Señales de honeypot, origen contra borde |
| `model/` | Observación, hipótesis, veracidad, interés |
| `plan/` | Puertos, gambas, orden, presupuesto, validación |
| `report/` | Partición, cabecera, render |
| `app.py`, `pipeline.py`, `state.py` | Orquestación, etapas, máquina de estados |

## Límites conocidos

- Las bandas de honeypot son aritmética sobre señales locales. No se han validado contra un NGFW real.
- El laboratorio prueba el camino de decisión de extremo a extremo en una máquina; no prueba el comportamiento a través de un firewall real.
- El handshake es de Chrome solo mientras `curl_cffi` es el cliente. En el fallback stdlib (`--impersonate none`, o ejecutar desde el árbol sin instalar) un fingerprint JA3 es de Python, diga lo que diga el User-Agent.
- La versión es la del perfil, no la última de Chrome: el handshake no se ha movido desde 152, así que una base de datos JA3 indexada por versión lee el major del perfil. Forzar `--user-agent` más nuevo solo ensancha esa brecha.
- El probe TLS está apagado por defecto en el cliente impersonado; `cert_san_on_ip` solo está disponible con `--tls-probe` o en el cliente stdlib.
- El veredicto de exposición usa cinco señales: `cert_san_on_ip`, `non_cdn_ports`, `aaaa_unproxied`, `cdn_asn` (tabla de rangos curada) y `cf_ray_header`. Un rango de CDN que falte en la tabla es un falso negativo, nunca un falso positivo.
