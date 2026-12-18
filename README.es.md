[English](README.md) | **Español**

egress es un asesor de caja negra para rutas de salida de una DMZ. Le das una URL
en el borde de la DMZ. Lee lo que el borde expone, lo convierte en hipótesis
falsables sobre qué es alcanzable detrás, e imprime dos listas ordenadas: lo que
la evidencia sostiene y lo que sigue siendo una suposición. Aconseja; nunca
explota.

```
pipx install .
egress https://dmz.example/ --no-sources --noise quiet
```

La cabecera declara el cliente, los paquetes gastados y el veredicto de
exposición. MAIN guarda lo que se observó directamente; CANDIDATES el resto,
cada fila con why_unverified y la comprobación exacta que la subiría. Cuatro
ejecuciones completas en [reports/](reports).

## De un vistazo

| Aspecto | Valor |
| --- | --- |
| Posición | desde cualquier sitio que resuelva el objetivo; una URL; sin credenciales |
| Necesita | Python 3.11+; curl_cffi y cryptography vienen con el paquete |
| Huella | un puñado de GET pasivos; --confirm abre sondeo dirigido dentro del presupuesto |
| Nunca | explota, autentica, hace fuerza bruta ni lee el host local |
| Dice no | lo no probado queda en CANDIDATES con el motivo y la comprobación que lo movería |

## Glosario

| Palabra | Significado |
| --- | --- |
| DMZ | red expuesta entre internet y la red interna |
| Borde | cara pública: el host y el puerto a los que apuntas |
| Hipótesis | afirmación falsable sobre qué es alcanzable detrás |
| Veracidad | cuánta evidencia la respalda (V0 a V4) |
| Honeypot | señal de que el objetivo es un señuelo o una trampa |
| Presupuesto | tope duro de paquetes dirigidos |

## Qué no hace

- No explota ni intenta autenticarse; la comprobación de XSS se queda en "indicated".
- No captura tráfico ni lee el host local; cada lectura es una petición que hizo.
- No afirma alcanzabilidad que no observó.

## Qué lee sin llamar

El visitante pide la página y los recursos que declara; el analizador lee la copia
cacheada:

- Orígenes de Content-Security-Policy, política CORS, dominio de cookies,
  nombres de backend en cabeceras de proxy, pistas preconnect, formularios que
  envían fuera.
- Comentarios, sourcemaps y bases de API en el marcado.
- Certificados (SAN): en el cliente stdlib, o con --tls-probe en el inmediato.
- Redirecciones: un destino local se sigue y se analiza, uno público se nombra.
- Los estáticos que pide un crawler (robots.txt, sitemap.xml, security.txt,
  humans.txt) y las rutas que declaran.
- Postura: cabeceras ausentes, página por defecto, errores verbosos, flags de
  cookies, SRI, contenido mixto, WWW-Authenticate, versiones cruzadas con
  egress/data/cves.json (offline, curado).
- Rutas de panel (/admin, /phpmyadmin, ...) y candidatos de inyección, de la
  misma página.

Dos comprobaciones sí llaman, una vez cada una y solo cuando aplican: la
redirección a https y el parámetro SSRF.

## Ruido

La fuerza bruta de rutas no es el trabajo; la huella se limita dos veces y se
publica en la cabecera.

- --noise quiet salta la fase dirigida: ni puerto ni ruta, todo queda candidato.
  El defecto es normal.
- --scanports barre la lista curada de puertos DMZ dentro del mismo presupuesto,
  exige --confirm, marca el ritmo a --scan-rate sondas por segundo (4 por
  defecto).
- --gambles ejecuta el conjunto de apuestas de SPEC 14 (/.git/HEAD, /.env,
  ...). Apagado por defecto.
- Dos 403, 429 o 503 seguidos paran la fase dirigida y la cabecera dice
  blocked: yes. Un Retry-After numérico se respeta, con tope de 30 segundos.

[![Log de acceso de nginx del laboratorio: una petición dirigida de la ejecución de egress](docs/docker-log.png)](docs/docker-log.png)

```
172.19.0.1 - - [17/Dec/2026:23:56:38 +0000] "GET /articles HTTP/1.1" 200 1010 "http://localhost:4200/" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36" "-"
```

## Instalación

```
pipx install .
```

Ejecutar desde el árbol de fuentes también funciona, pero el cliente cae al
stdlib y deja la huella TLS de Python detrás; lo dice en stderr.

```
git clone https://github.com/n0hupsec/egress
cd egress
python3 -m egress --help
```

--transport es real por defecto; fake es un doble de fixture para tests y demos.

El paquete también instala `egress-gui`, una ventana pequeña en tema oscuro
(Tkinter) sobre la misma CLI: mismas banderas, previsualización del comando y
botón Guardar. Desde el árbol: `py -3 -m egress.gui`.

[![Interfaz de egress](docs/gui.png)](docs/gui.png)

_Interfaz de egress_

## El modelo de confianza

egress es un modelo de decisión sobre evidencia, no un escáner que imprime lo
que vio.

| Nota | Significado |
| --- | --- |
| V0 | Refutada por una observación decisiva |
| V1 | Una fuente débil, o solo inferencia |
| V2 | Una observación decisiva, o dos o tres de apoyo |
| V3 | Dos observaciones decisivas, o seis de apoyo |
| V4 | Reservada al auditor; la herramienta nunca la asigna |

Las notas se topan, no se promedian; solo se registra el tope que ata. none es
una comprobación decisiva que corrió y no encontró nada; unknown es una que
nunca corrió.

- MAIN exige una observación directa, cero alternativas sin resolver y nada de
  evidencia solo heurística. Una fila se marca en verde [+] solo cuando además no
  tiene honeypot alto y tiene o bien una señal preauth o bien un interés de al
  menos 70.
- CANDIDATES es todo lo demás; cada fila lleva why_unverified y promote_if.

Un MAIN fino con candidatas presentes emite "main list thin, review candidates".

## Una ejecución real

La captura de abajo es la pasada pasiva contra la página del autor; los comandos
dirigidos necesitan presupuesto y permiso.

```
py -3 -m egress --transport real --format md --no-sources --noise quiet https://n0hupsec.github.io/
py -3 -m egress --transport real --format md --no-sources --confirm --budget 30 https://n0hupsec.github.io/
py -3 -m egress --transport real --format md --no-sources --confirm --budget 30 http://localhost:4200/
```

[![Salida de egress contra n0hupsec.github.io](docs/egress-result.png)](docs/egress-result.png)

_Lista de candidatas de la pasada pasiva contra n0hupsec.github.io: nombres DNS, secretos, comentarios y cabeceras de proxy, no solo rutas._

## Firma del cliente

El cliente por defecto es curl_cffi y su perfil lleva toda la identidad como un
conjunto: User-Agent, orden de cabeceras, client hints y handshake. La
herramienta añade solo Referer y Cookie, los dos campos que JA4H excluye del
hash.

Un --user-agent o --language explícito reemplaza el valor del perfil y la
cabecera anota la brecha. --impersonate none cambia al cliente stdlib y deja la
huella TLS de Python detrás.

| Bandera | Efecto |
| --- | --- |
| --user-agent TEXT | User-Agent enviado; un valor Mozilla/ mantiene las cabeceras de navegador |
| --referer URL | Referer en cada petición |
| --language TEXT | Accept-Language; el perfil decide por defecto |
| --jitter WINDOW | lognormal:M,S (defecto 0.7,0.9), A-B uniforme, S de 0 a S, 0 lo apaga |
| --impersonate BROWSER | perfil de curl_cffi para handshake y HTTP/2 |
| --tls-probe | lee el certificado con un segundo handshake; apagado por defecto |
| --ca-bundle PATH | PEM con la CA que firma los objetivos |
| --insecure | sin verificación de certificados; la cabecera lo dice |

La cabecera nombra el cliente y la política TLS.

## Presupuesto

| Límite | Defecto | Con --confirm |
| --- | --- | --- |
| Paquetes por ejecución | 10 | 30 |
| Paquetes, rol desconocido | 6 | 6 |
| Paquetes por ráfaga | 3 | 3 |
| Segundos entre ráfagas | 20 | 20 |
| Negativas por ventana | 8 | 8 |
| Ventana | 60 s | 60 s |

Un honeypot alto multiplica el presupuesto por 0.6 y topa el cruce en V2.
--budget N es un techo duro sobre cada paquete dirigido (rutas, postura,
gambas). Presupuesto cero en PROBE salta a SELECT en vez de abortar. Los números
viven en egress/data/opsec.yaml.

## Alcance y la prueba del cruce

- --scope declara hosts, sufijos con punto y CIDRs. Lo de fuera se degrada como
  out of scope sin gastar un paquete.
- --listen ADDR:PORT le da al objetivo `http://ADDR:PORT/token` para la
  comprobación SSRF; confirma solo cuando el token vuelve. --listen-public HOST
  fija el host al que el objetivo debe llamar.
- --internal ADDR:PORT añade dos fetches cronometrados, uno a la dirección
  interna y otro a 10.255.255.1; los tiempos van a la cabecera como una línea
  timing:.

## Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Informe producido |
| 1 | Fallo no clasificado |
| 2 | Error de uso |
| 3 | Retirado: nunca se requiere root |
| 4 | Retirado: no hace falta ruta local |
| 5 | Nada viable en SELECT y sin --force |
| 6 | EXIT alcanzado sin informe |
| 7 | Fallo de partición |
| 8 | Retirado: no hay ventana de observación |

## Arquitectura

| Módulo | Responsabilidad |
| --- | --- |
| collect/ | Fetching: transporte, visitante de recon, fuentes externas |
| collect/probes/ | Ejecutar una sonda sobre el cable |
| analyze/ | Extracción offline de HTML y JS cacheados |
| infer/ | Señales de honeypot, origen contra borde |
| model/ | Observación, hipótesis, veracidad, interés |
| plan/ | Puertos, gambas, orden, presupuesto, validación |
| report/ | Partición, cabecera, render |
| app.py, pipeline.py, state.py | Orquestación, etapas, máquina de estados |

## Veredicto de exposición

Desde la IP resuelta la cabecera dice edge, origin o unknown. Señales de origin:
SAN del certificado en la IP, puertos no CDN abiertos, AAAA sin proxificar, DNS
inverso de datacenter. Señales de edge: ASN de CDN en una tabla curada, DNS
inverso de CDN, cabecera de caché. Sin ninguna, unknown.

## Límites conocidos

- Detrás de un CDN grande el veredicto es edge; el origin no aparece.
- Las señales de honeypot son heurísticas; no se han validado contra un NGFW real.
- El lab prueba el camino de decisión en una máquina, no a través de un firewall real.
- Con el fallback stdlib la huella TLS es de Python.
- El probe TLS está apagado por defecto: cert_san_on_ip solo sale con --tls-probe
  o en el cliente stdlib.
