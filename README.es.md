# egress

[English](README.md) | **Español**

Un asesor de caja negra para rutas de salida desde una DMZ. Le das una URL en el
borde del DMZ. Lee lo que el borde expone, lo convierte en hipótesis falsables
sobre lo que hay detrás, y escribe dos listas ordenadas: lo que sostiene la
evidencia y lo que sigue siendo una suposición. Aconseja; nunca explota.

Estado: implementación de referencia. CI en Linux y Windows; la plataforma objetivo es Linux (SPEC §2).

## Dónde se ejecuta

Desde cualquier sitio que resuelva el objetivo: normalmente internet, una URL, sin credenciales.

Esa posición es el producto. La herramienta solo ve el borde, así que toda hipótesis sale de lo que el borde publica. No exige root y no hace ninguna lectura local, de modo que la red del propio auditor nunca puede confundirse con la del objetivo.

No necesita sensor, ni agente, ni cuenta en la nube, ni credenciales.

## Lo que no hace

- No explota y no intenta autenticarse.
- No explota el XSS; la comprobación estática se queda en «indicado».
- No captura tráfico ni lee el host; cada lectura es una petición que hizo.
- No afirma alcanzabilidad que no haya observado. Todo lo no probado va a
  CANDIDATAS con su motivo.

## Lo que lee sin llamar

Casi todo lo que una DMZ cuenta está en lo que ya mandó. El visitante descarga la
página y los recursos que la página declara, y de ahí el analizador saca los
orígenes que confía en su Content-Security-Policy, su política CORS, el dominio de
sus cookies, los nombres de backend de sus cabeceras de proxy, sus pistas
preconnect y los formularios que envían a otro sitio. Los certificados sueltan sus
SAN, las redirecciones dicen dónde entrega el borde, y el marcado suelta sus
comentarios, sourcemaps y bases de API.

También se descargan los estáticos que pediría un rastreador, y ninguno es una sonda:
`robots.txt`, `sitemap.xml`, `security.txt` y `humans.txt`. Sus rutas `Disallow`, sus
entradas `loc` y las URL de security.txt se leen como lo que el sitio declara de sí.

Un `sitemapindex` se sigue un nivel, y el sitemap hijo ocupa una de las cuatro plazas de
estático, así que el techo pasivo no se mueve. Pasadas 200 entradas `loc` en un sitemap la
lista se corta y el informe lo dice. Una ruta declarada se etiqueta con el estático que la
declaró y ordena por debajo de una ruta que la página llama de verdad.

Sobre la misma página en caché también puntúa la postura: qué cabeceras de
seguridad faltan, si sigue instalada la página por defecto, si un error vuelca una
traza, si las cookies llevan Secure y HttpOnly, si un script externo tiene hash de
integridad, si una página https sigue tirando de recursos http, y qué pide
WWW-Authenticate. Una versión revelada se cruza con `egress/data/cves.json`, curado, fechado
y offline, así que ninguna consulta sale de la máquina.

Las rutas de administración y los candidatos a inyección salen de esa misma página en caché: una lista curada de paneles (`/admin`, `/phpmyadmin`, `/manager`, `/console`) se publica como endpoint en el origen del objetivo, y cualquier formulario con un campo con nombre o cualquier URL literal con parámetros se lista como candidato a prueba manual. No se envía ningún payload.

Dos comprobaciones sí llaman, una vez cada una y solo si aplican: si la URL http
redirige a https, y si un parámetro hace que el servidor busque una URL que se le
entrega.

## Ruido

La fuerza bruta de rutas no es el trabajo; ffuf y gobuster lo hacen mejor. Lo que
importa aquí es la huella, así que se publica en la cabecera y se topa dos veces:
la fase pasiva son un puñado de peticiones y la dirigida pasa por el presupuesto.

`--noise quiet` se salta la fase dirigida entera. No se toca ni un puerto ni una
ruta, todo se queda en candidata y la cabecera dice `noise: quiet` para que el
informe declare con qué contrato se produjo. Por defecto, `normal`.

`--scanports` es la única bandera que añade tráfico a propósito: recorre la lista
curada de puertos de DMZ (176 entradas, un comentario por servicio) con su propio
presupuesto, su propia concurrencia y un timeout que informa `filtered` y nunca
`closed`. Está desactivada por defecto porque es lo más ruidoso que hace la
herramienta.

![registro de accesos de nginx del laboratorio: una sesión de navegador y un lanzamiento de egress](docs/docker-log.png)

*El registro del propio laboratorio: el mismo User-Agent de Chrome en la carga de la página y en las dos apuestas que pilló la foto. Nada en las primeras once líneas separa la herramienta de un visitante; las apuestas son las únicas líneas que destacan, y solo existen con `--confirm`. La foto muestra la cadena de macOS: ahora el defecto es Windows, y el juego de apuestas tiene cinco.*

## Instalación

Python 3.11 o superior, y un solo comando:

    pipx install .

`curl_cffi` y `cryptography` vienen con el paquete, así que el cliente de navegador, su
handshake TLS y el lector de certificados están ahí en la primera ejecución. En un Python
de sistema que rechaza `pip install` fuera de un entorno virtual, que es el caso de
Debian y Kali, `pipx` es el camino corto; un `python -m venv` y `pip install .` dentro
funcionan igual.

Ejecutar desde el árbol sin instalar también funciona, pero el cliente cae al stdlib, que
deja la huella TLS de Python, y lo avisa por stderr.

    git clone https://github.com/n0hupsec/egress
    cd egress
    python3 -m egress --help

`--transport` vale `real` por defecto. `--transport fake` cambia a un doble de
fixture para tests y demos, que no necesita red.

## El modelo de confianza

Esta es la parte que merece leerse. egress no es un escáner que imprime todo lo
que vio; es un modelo de decisión sobre evidencia, y la mayor parte del código
existe para mantener lo no probado fuera de la cabecera del informe.

Toda hipótesis lleva una nota de veracidad:

| Nota | Significado |
| --- | --- |
| V0 | Refutada por una observación decisiva |
| V1 | Una única fuente débil, o solo inferencia |
| V2 | Dos o tres fuentes, o un requisito sin confirmar |
| V3 | Cuatro o cinco fuentes |
| V4 | Seis o más; la herramienta nunca la asigna |

Las notas se topan, no se promedian, y solo se registra el tope que ata. Se
distinguen dos ausencias a propósito: `none` es una comprobación decisiva que se
ejecutó y no encontró nada, `unknown` es una comprobación que nunca se ejecutó.
Colapsarlas es como los escáneres acaban mintiendo.
El informe se separa por lo que puede defender:

- **MAIN** exige una observación directa, cero alternativas sin resolver y nada
  de evidencia solo heurística. Un elemento MAIN se marca en verde `[+]` solo si
  además no tiene honeypot alto y presenta una señal preauth o un interés de al menos 70.
- **CANDIDATAS** es todo lo demás, y toda candidata debe llevar
  `why_unverified` y `promote_if`, la comprobación exacta que la subiría.

Un MAIN corto con candidatas presentes emite `main list thin, review candidates`
en vez de rellenar. La herramienta prefiere tres hallazgos defendidos a treinta
sin defender.

## Una ejecución real

El comando de abajo es reproducible: apunta a la página del propio autor, que lleva
unos positivos a propósito, y no necesita laboratorio.

```
py -3.13 -m egress --transport real --format md --brief --no-sources --confirm --force --budget 30 --scope n0hupsec.github.io http://n0hupsec.github.io
```

El informe completo de una ejecución así está en
[`examples/report.md`](examples/report.md). Abre con una tabla de una línea por hallazgo
y después el razonamiento y el comando de cada fila.

Una fila lleva `[+]` cuando está defendida: observación directa, sin honeypot alto y con
señal de preauth o un interés de 70 o más. Cuando nada llega a ese listón, el informe lo
dice, y ese es el resultado honesto: una página que responde no prueba un cruce.

![Salida de egress contra el host de laboratorio](docs/egress-result.png)

*Lanzamiento real contra el host de laboratorio.*

## Firma del cliente

Cada petición se identifica como un navegador, no como la herramienta: un User-Agent de
Chrome, sus cabeceras `Accept`, `Accept-Language` y `Sec-Fetch-*`, y un ClientHello que
ofrece `h2`. El cliente por defecto es `curl_cffi`, y su perfil lleva la identidad completa
como un conjunto: User-Agent, orden de cabeceras, client hints y handshake. El perfil por
defecto es el Chrome más nuevo que traiga el `curl_cffi` instalado, que es Windows: en una
DMZ la plataforma que canta es la que no está, y un parque de oficina es Windows.

La cadena y las client hints se derivan de ese perfil en vez de copiarse de él: su mayor,
su build de Windows, la lista de marcas `Sec-CH-UA` que Chromium calcula para ese mayor y
las nueve pistas que manda un Chrome en Windows, en su orden. `Sec-CH-UA-Platform` dice
`"Windows"`, la arquitectura `x86`, la bitness `64` y la versión de plataforma es de
Windows 11, así que nada contradice la cadena. `Accept-Language` es `en-US,en;q=0.9`. El
handshake TLS y HTTP/2 de Chrome es idéntico desde la 152, así que el perfil solo tiene que
ser de Chrome y la versión viaja donde se lee: un servidor distingue la 152 de la 159 por
las cadenas, no por el handshake. Si `--user-agent` separa la cadena del perfil, la cabecera
lo dice. `--impersonate` acepta cualquier perfil que traiga el build; `none` cambia al
cliente stdlib y deja la huella TLS de Python.

La marca falsa y su orden se calculan desde el mayor, no se escriben, así que subir la
versión no puede dejar una lista de marcas que ningún Chrome real manda. Cuando el
`curl_cffi` instalado no trae ningún perfil de Chrome, el transporte cae a `chrome` y la
cabecera lo registra.

| Banderas | Efecto |
| --- | --- |
| `--user-agent TEXT` | el User-Agent enviado; un valor `Mozilla/` mantiene el juego de cabeceras de navegador, cualquier otro envía las planas de auditor |
| `--referer URL` | un Referer en cada petición |
| `--jitter VENTANA` | un punto aleatorio en una ventana antes de cada petición: `S` es de cero a `S`, `A-B` es una ventana explícita, `0` la apaga. Activa por defecto: 0,15-0,75 s dirigidas y 0,02-0,15 s entre assets |
| `--impersonate BROWSER` | el perfil de curl_cffi para el handshake y el HTTP/2; el Chrome más nuevo por defecto, `none` fuerza el cliente stdlib |
| `--ca-bundle RUTA` | un fichero PEM con la CA que firma los objetivos, para PKI interna |
| `--insecure` | sin verificación de certificado; la cabecera lo dice |

`EGRESS_USER_AGENT` fija el User-Agent sin repetir la bandera. Los certificados se leen
una vez por host con un handshake de forma de navegador (ALPN `h2`, orden de cifrados de
Chrome), así que el informe conserva la evidencia de los SAN sin una conexión que parezca
Python por petición. Sobre HTTP plano no hay handshake que imitar; solo cambian las
cabeceras. La cabecera nombra el cliente y la política TLS, así que el informe nunca
esconde la huella que dejó la ejecución.

## Presupuesto

El sondeo es lo único que toca el objetivo, así que está topado dos veces.

| Límite | Por defecto | Con `--confirm` |
| --- | --- | --- |
| Paquetes por ejecución | 10 | 30 |
| Paquetes, rol desconocido | 6 | 6 |
| Paquetes por ráfaga | 3 | 3 |
| Segundos entre ráfagas | 20 | 20 |
| Negativas por ventana | 8 | 8 |
| Ventana | 60 s | 60 s |

Una señal alta de honeypot multiplica el presupuesto por 0,6 y topa el cruce en
V2. `--budget N` es un techo duro sobre cada paquete dirigido: rutas, postura y
gambas cuentan contra él, y al motor se le pasa lo que queda, no el total. La
fase pasiva lleva su propio contador y nunca se come el margen dirigido. Presupuesto
cero en PROBE salta a SELECT en vez de abortar.

La cabecera publica la huella en escalones de todos los paquetes que vio el objetivo
(pasivos, dirigidos y conexiones de puerto) contra ese techo: `<5%`, `<10%`, `<25%`,
`<50%`, `<75%`, `<100%` o `100%`. Responde a una pregunta: cuánto rastro deja la
ejecución para que un forense la reconstruya.

Las cifras son un punto de partida elegido para una evaluación silenciosa, no
una medición. Viven en `egress/data/opsec.yaml` y están para editarlas por encargo.
## Alcance y prueba del cruce

`--scope` declara lo que permite el encargo: una lista separada por comas de hosts, sufijos con punto y CIDR. Lo que queda fuera no se toca: rutas, postura y gambas se degradan como `out of scope` sin gastar un paquete, y un redirect que aterriza fuera se nombra. Sin `--scope`, todo está en alcance.

`--listen ADDR:PORT` abre un listener en el host de auditoría. El chequeo `ssrf_param` entrega al objetivo `http://ADDR:PORT/<token>` en lugar de un marcador muerto, y solo confirma si ese token vuelve. Es una petición que hizo el propio objetivo: la diferencia entre una reflexión y un cruce. Sin `--listen` el chequeo sigue siendo heurístico y el informe lo dice.

`--internal ADDR:PORT` añade dos peticiones cronometradas por el mismo parámetro, una a la dirección interna y otra a `192.0.2.1` (TEST-NET-1). Los dos tiempos salen en la cabecera como línea `timing:`. No se confirma nada con ellos: una diferencia amplia es evidencia de que el host interno respondió desde el objetivo, y decide el auditor.

## Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Informe emitido |
| 1 | Fallo no clasificado |
| 2 | Error de uso |
| 3 | Retirado: root no es necesario |
| 4 | Retirado: no se necesita ruta local |
| 5 | Nada viable en SELECT y sin `--force` |
| 6 | EXIT sin informe |
| 7 | Fallo de partición |
| 8 | Retirado: no hay ventana de observación |

## Arquitectura

| Módulo | Responsabilidad |
| --- | --- |
| `collect/` | Obtención: transporte, visitante de recon, fuentes externas, lecturas locales |
| `collect/probes/` | Ejecutar un sondeo sobre la red |
| `analyze/` | Extracción offline de HTML y JS en caché |
| `infer/` | Señales de honeypot, origen contra borde |
| `model/` | Observación, hipótesis, veracidad, interés |
| `plan/` | Puertos, apuestas, orden, presupuesto, validación |
| `report/` | Partición, cabecera, render |
| `app.py`, `pipeline.py`, `state.py` | Orquestación, etapas, máquina de estados |

## Límites conocidos

- Las bandas de honeypot son aritmética sobre señales locales. No se han
  validado contra un NGFW real.
- El laboratorio prueba el camino de decisión de punta a punta en una máquina;
  no prueba el comportamiento a través de un cortafuegos real.
- El handshake es de Chrome solo mientras el cliente sea `curl_cffi`. En el respaldo stdlib
  (`--impersonate none`, o ejecutar desde el árbol sin instalar) la huella JA3 es de Python,
  diga lo que diga el User-Agent.
- La versión es la del perfil, no la última de Chrome: el handshake no se mueve desde la
  152, así que una base de datos JA3 indexada por versión lee el mayor del perfil. Forzar
  `--user-agent` a algo más nuevo solo abre esa brecha.
