# egress

[English](README.md) | **Español**

Un asesor de caja negra para rutas de salida desde una DMZ. Le das una URL en el
borde del DMZ. Lee lo que el borde expone, lo convierte en hipótesis
falsables sobre lo que hay detrás, y escribe dos listas ordenadas: lo que
sostiene la evidencia y lo que sigue siendo una suposición. Aconseja; nunca
explota.

Estado: implementación de referencia, 662 tests, CI en Linux y Windows, 217
comprobaciones de invariantes en `verify.ps1`.

## Dónde se ejecuta

En un jump box **dentro del perímetro, a un salto del borde del DMZ**, como
root.

Esa posición es el producto. La herramienta necesita ver el borde desde dentro
y necesita lecturas locales que exigen root: la tabla ARP, los sockets a la
escucha y la tabla de rutas. Desde internet se obtiene la misma página pero se
pierde el contexto de vecino y de ruta que convierte un hallazgo en hipótesis.
Se exige root (`E_NOT_ROOT`), igual que una ruta por defecto (`E_NO_ROUTE`).

No necesita sensor, ni agente, ni cuenta en la nube, ni credenciales.

## Lo que no hace

- No explota y no intenta autenticarse.
- No hace XSS; eso es trabajo del auditor, la herramienta solo deja una
  candidata.
- No captura tráfico; cada lectura es una petición que hizo o un fichero local.
- No afirma alcanzabilidad que no haya observado. Todo lo no probado va a
  CANDIDATAS con su motivo.
## Instalaci�n

Python 3.11 o superior. Sin dependencias de terceros.

    git clone https://github.com/n0hupsec/egress
    cd egress
    python3 -m egress --help

`--transport` vale `fake` por defecto, un doble de fixture pensado para tests y
demos. Contra un objetivo real se pasa `--transport real`.

## El modelo de confianza

Esta es la parte que merece leerse. egress no es un esc�ner que imprime todo lo
que vio; es un modelo de decisi�n sobre evidencia, y la mayor parte del c�digo
existe para mantener lo no probado fuera de la cabecera del informe.

Toda hip�tesis lleva una nota de veracidad:

| Nota | Significado |
| --- | --- |
| V0 | Refutada por una observaci�n decisiva |
| V1 | Una �nica fuente d�bil, o solo inferencia |
| V2 | Dos o tres fuentes, o un requisito sin confirmar |
| V3 | Cuatro o cinco fuentes |
| V4 | Seis o m�s; la herramienta nunca la asigna |

Las notas se topan, no se promedian, y solo se registra el tope que ata. Se
distinguen dos ausencias a prop�sito: `none` es una comprobaci�n decisiva que se
ejecut� y no encontr� nada, `unknown` es una comprobaci�n que nunca se ejecut�.
Colapsarlas es como los esc�neres acaban mintiendo.

El informe se separa por lo que puede defender:

- **MAIN** exige una observaci�n directa, cero alternativas sin resolver y nada
  de evidencia solo heur�stica. Un elemento MAIN se marca en verde `[+]` solo si
  adem�s tiene una se�al o un inter�s de al menos 60.
- **CANDIDATAS** es todo lo dem�s, y toda candidata debe llevar
  `why_unverified` y `promote_if`, la comprobaci�n exacta que la subir�a.

Un MAIN corto con candidatas presentes emite `main list thin, review
candidates` en vez de rellenar. La herramienta prefiere tres hallazgos
defendidos a treinta sin defender.

## Una ejecuci�n real

`lab/` monta un laboratorio de dos hosts en una m�quina: una p�gina de DMZ que
filtra un host interno en un comentario y en una constante JS, y escuchas en el
lado interno. Se lanza con `sudo bash lab/dmz_demo.sh` desde la ra�z del repo.
La transcripci�n completa est� en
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
degradaciones en vez de desaparecer. Las dos hip�tesis que un sondeo confirm�
subieron a MAIN con `[+]`; las cuatro que no, se quedaron en CANDIDATAS con su
motivo. Y la ejecuci�n se par� a los tres paquetes, porque el ritmo de r�faga
permite tres antes de pedir una pausa, aunque quedara presupuesto.

## Presupuesto

El sondeo es lo �nico que toca el objetivo, as� que est� topado dos veces.

| L�mite | Por defecto | Con `--confirm` |
| --- | --- | --- |
| Paquetes por ejecuci�n | 10 | 30 |
| Paquetes, rol desconocido | 6 | 6 |
| Paquetes por r�faga | 3 | 3 |
| Segundos entre r�fagas | 20 | 20 |
| Negativas por ventana | 8 | 8 |
| Ventana | 60 s | 60 s |

Una se�al alta de honeypot multiplica el presupuesto por 0,6 y topa el cruce en
V2. `--budget N` baja el techo de la ejecuci�n y es un tope duro: al motor se le
pasa lo que queda, no el total. Presupuesto cero en PROBE salta a SELECT en vez
de abortar.

Las cifras son un punto de partida elegido para una evaluaci�n silenciosa, no
una medici�n. Viven en `data/opsec.yaml` y est�n para editarlas por encargo.

## C�digos de salida

| C�digo | Significado |
| --- | --- |
| 0 | Informe emitido |
| 1 | Fallo no clasificado |
| 2 | Error de uso |
| 3 | Sin root |
| 4 | Sin ruta por defecto utilizable |
| 5 | Nada viable en SELECT y sin `--force` |
| 6 | EXIT sin informe |
| 7 | Fallo de partici�n |
| 8 | PROBE antes de la ventana de observaci�n |

## Arquitectura

| M�dulo | Responsabilidad |
| --- | --- |
| `collect/` | Obtenci�n: transporte, visitante de recon, fuentes externas, lecturas locales |
| `collect/probes/` | Ejecutar un sondeo sobre la red |
| `analyze/` | Extracci�n offline de HTML y JS en cach� |
| `infer/` | Topolog�a, se�ales de honeypot, origen contra borde |
| `model/` | Observaci�n, hip�tesis, veracidad, inter�s |
| `plan/` | Puertos, apuestas, orden, presupuesto, validaci�n |
| `report/` | Partici�n, cabecera, render |
| `app.py`, `pipeline.py`, `state.py` | Orquestaci�n, etapas, m�quina de estados |

## Tests

    py -3 -m pytest -q      # Windows
    python3 -m pytest -q    # Linux

667 tests, uno saltado. `verify.ps1` ejecuta 217 invariantes estructurales,
incluido el hash congelado de la SPEC y la tabla de trazas. La CI corre ambos
sistemas en cada pull request.

## L�mites conocidos

- Las bandas de honeypot son aritm�tica sobre se�ales locales. No se han
  validado contra un NGFW real.
- El laboratorio prueba el camino de decisi�n de punta a punta en una m�quina;
  no prueba el comportamiento a trav�s de un cortafuegos real.
- Las SANs del certificado se capturan, pero todav�a no se usan como evidencia.
