# egress

[English](README.md) | **EspaÃ±ol**

Un asesor de caja negra para rutas de salida desde una DMZ. Le das una URL en el
borde del DMZ. Lee lo que el borde expone, lo convierte en hipÃ³tesis
falsables sobre lo que hay detrÃ¡s, y escribe dos listas ordenadas: lo que
sostiene la evidencia y lo que sigue siendo una suposiciÃ³n. Aconseja; nunca
explota.

Estado: implementaciÃ³n de referencia, 662 tests, CI en Linux y Windows, 217
comprobaciones de invariantes en `verify.ps1`.

## DÃ³nde se ejecuta

En un jump box **dentro del perÃ­metro, a un salto del borde del DMZ**, como
root.

Esa posiciÃ³n es el producto. La herramienta necesita ver el borde desde dentro
y necesita lecturas locales que exigen root: la tabla ARP, los sockets a la
escucha y la tabla de rutas. Desde internet se obtiene la misma pÃ¡gina pero se
pierde el contexto de vecino y de ruta que convierte un hallazgo en hipÃ³tesis.
Se exige root (`E_NOT_ROOT`), igual que una ruta por defecto (`E_NO_ROUTE`).

No necesita sensor, ni agente, ni cuenta en la nube, ni credenciales.

## Lo que no hace

- No explota y no intenta autenticarse.
- No hace XSS; eso es trabajo del auditor, la herramienta solo deja una
  candidata.
- No captura trÃ¡fico; cada lectura es una peticiÃ³n que hizo o un fichero local.
- No afirma alcanzabilidad que no haya observado. Todo lo no probado va a
  CANDIDATAS con su motivo.
## Instalación

Python 3.11 o superior. Sin dependencias de terceros.

    git clone https://github.com/n0hupsec/egress
    cd egress
    python3 -m egress --help

`--transport` vale `fake` por defecto, un doble de fixture pensado para tests y
demos. Contra un objetivo real se pasa `--transport real`.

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
  además tiene una señal o un interés de al menos 60.
- **CANDIDATAS** es todo lo demás, y toda candidata debe llevar
  `why_unverified` y `promote_if`, la comprobación exacta que la subiría.

Un MAIN corto con candidatas presentes emite `main list thin, review
candidates` en vez de rellenar. La herramienta prefiere tres hallazgos
defendidos a treinta sin defender.

## Una ejecución real

`lab/` monta un laboratorio de dos hosts en una máquina: una página de DMZ que
filtra un host interno en un comentario y en una constante JS, y escuchas en el
lado interno. Se lanza con `sudo bash lab/dmz_demo.sh` desde la raíz del repo.
La transcripción completa está en
[`lab/demo-output.txt`](lab/demo-output.txt); esto es el principio:
[!] degraded: /.git/HEAD: status 404
[!] degraded: /.env: status 404
[!] degraded: /backup.zip: status 404

target: http://10.0.2.24:8080/
ip: 10.0.2.24
profile: onprem_ngfw
budget_used: 3
budget_total: 6
packets: 3
forensic: <5%
topology: B
honeypot: low

MAIN
[+] h-api_base-1 V1 interest=70
api base may front an internal service: http://db01.corp.internal:5432/v1/orders
observed: api_base = http://db01.corp.internal:5432/v1/orders
inference: the api_base seen at the edge may repeat behind the DMZ
bridge: the DMZ service shares its deployment with the internal one
downgrade: the command returns 404 from the lab
upgrade: the command returns 200 with the same body as the edge

$ curl -s -o /dev/null -w '%{http_code}' http://db01.corp.internal:5432/v1/orders

Hay tres cosas que mirar. Las apuestas que devuelven 404 se reportan como
degradaciones en vez de desaparecer. Las dos hipótesis que un sondeo confirmó
subieron a MAIN con `[+]`; las cuatro que no, se quedaron en CANDIDATAS con su
motivo. Y la ejecución se paró a los tres paquetes, porque el ritmo de ráfaga
permite tres antes de pedir una pausa, aunque quedara presupuesto.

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
V2. `--budget N` baja el techo de la ejecución y es un tope duro: al motor se le
pasa lo que queda, no el total. Presupuesto cero en PROBE salta a SELECT en vez
de abortar.

Las cifras son un punto de partida elegido para una evaluación silenciosa, no
una medición. Viven en `data/opsec.yaml` y están para editarlas por encargo.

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

667 tests, uno saltado. `verify.ps1` ejecuta 217 invariantes estructurales,
incluido el hash congelado de la SPEC y la tabla de trazas. La CI corre ambos
sistemas en cada pull request.

## Límites conocidos

- Las bandas de honeypot son aritmética sobre señales locales. No se han
  validado contra un NGFW real.
- El laboratorio prueba el camino de decisión de punta a punta en una máquina;
  no prueba el comportamiento a través de un cortafuegos real.
- Las SANs del certificado se capturan, pero todavía no se usan como evidencia.
