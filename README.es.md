# egress

[English](README.md) | **Español**

Un asesor de caja negra para rutas de salida desde una DMZ. Le das una URL en el
borde del DMZ. Lee lo que el borde expone, lo convierte en hipótesis falsables
sobre lo que hay detrás, y escribe dos listas ordenadas: lo que sostiene la
evidencia y lo que sigue siendo una suposición. Aconseja; nunca explota.

Estado: implementación de referencia, 895 tests, CI en Linux y Windows (plataforma objetivo Linux, SPEC §2), 62
comprobaciones de invariantes en `verify.ps1`.

## Dónde se ejecuta

En un jump box **dentro del perímetro, a un salto del borde del DMZ**, como root.

Esa posición es el producto. La herramienta necesita ver el borde desde dentro y
necesita lecturas locales que exigen root: la tabla ARP, los sockets a la
escucha y la tabla de rutas. Desde internet se obtiene la misma página pero se
pierde el contexto de vecino y de ruta que convierte un hallazgo en hipótesis.
Se exige root (`E_NOT_ROOT`), igual que una ruta por defecto (`E_NO_ROUTE`).

No necesita sensor, ni agente, ni cuenta en la nube, ni credenciales.

## Lo que no hace

- No explota y no intenta autenticarse.
- No explota el XSS; la comprobación estática se queda en «indicado».
- No captura tráfico; cada lectura es una petición que hizo o un fichero local.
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

## Instalación

Python 3.11 o superior. Sin dependencias de terceros en el núcleo; el extra opcional
`[ja3]` añade `curl_cffi` para la impersonación de navegador.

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

El informe completo de una ejecución así, con su razonamiento y sus comandos, está en
[`examples/report.md`](examples/report.md).

Una fila lleva `[+]` cuando está defendida: observación directa, sin honeypot alto y con
señal de preauth o un interés de 70 o más. Cuando nada llega a ese listón, el informe lo
dice, y ese es el resultado honesto: una página que responde no prueba un cruce.

## Firma del cliente

Cada petición se identifica como `egress` por defecto. Cuatro mandos cambian lo que ve el
objetivo, y ninguno cambia lo que afirma el informe.

| Banderas | Efecto |
| --- | --- |
| `--user-agent TEXT` | el User-Agent enviado; además activa el juego de cabeceras de navegador |
| `--referer URL` | un Referer en cada petición |
| `--jitter S` | una pausa aleatoria de hasta S segundos antes de cada petición dirigida |
| `--impersonate BROWSER` | perfil de curl_cffi: el handshake TLS y el HTTP/2 de ese navegador |

`EGRESS_USER_AGENT` fija el User-Agent sin repetir la bandera. La impersonación necesita el
extra: `pip install egress[ja3]`. Sobre HTTP plano no hay handshake que imitar, así que solo
aporta el orden de cabeceras; sobre HTTPS es lo que importa.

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
| 3 | Sin root |
| 4 | Sin ruta por defecto utilizable |
| 5 | Nada viable en SELECT y sin `--force` |
| 6 | EXIT sin informe |
| 7 | Fallo de partición |
| 8 | PROBE antes de la ventana de observación |

## Arquitectura

| Módulo | Responsabilidad |
| --- | --- |
| `collect/` | Obtención: transporte, visitante de recon, fuentes externas, lecturas locales |
| `collect/probes/` | Ejecutar un sondeo sobre la red |
| `analyze/` | Extracción offline de HTML y JS en caché |
| `infer/` | Topología, señales de honeypot, origen contra borde |
| `model/` | Observación, hipótesis, veracidad, interés |
| `plan/` | Puertos, apuestas, orden, presupuesto, validación |
| `report/` | Partición, cabecera, render |
| `app.py`, `pipeline.py`, `state.py` | Orquestación, etapas, máquina de estados |

## Tests

    py -3 -m pytest -q      # Windows
    python3 -m pytest -q    # Linux

895 tests, uno saltado. `verify.ps1` ejecuta 62 invariantes estructurales, incluido el
hash congelado de la SPEC. La CI corre la suite completa en Linux y Windows con Python
3.11, 3.12 y 3.13, en cada push y en cada pull request.

## Límites conocidos

- Las bandas de honeypot son aritmética sobre señales locales. No se han
  validado contra un NGFW real.
- El laboratorio prueba el camino de decisión de punta a punta en una máquina;
  no prueba el comportamiento a través de un cortafuegos real.
