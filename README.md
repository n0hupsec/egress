# egress

Mapeador de egreso desde una DMZ. Caja negra, pasivo primero, presupuesto de paquetes
explícito. Entrada: una URL. Salida: dos listas ordenadas y falsables de hipótesis de
cruce hacia la red interna. Aconseja, nunca explota.

## Por qué
Unas 200 herramientas de seguridad y ninguna que responda a "estoy en la DMZ, ¿por dónde
se sale?". El 70 % del valor está en recon y analyze offline; el sondeo confirma, no
descubre. Por eso el paquete es caro y escaso.

## Matemática de OPSEC
Palo Alto alerta a 100 destinos en 2 s y no viene configurado por defecto; Fortinet no
trae DoS de fábrica. El riesgo real no es contar puertos, es el WAF y GuardDuty. De ahí
10 paquetes, 3 por ráfaga, 20 s entre ráfagas y 8 negativas por ventana de 60 s.

## Modelo de confianza
V0 a V4, con V4 solo para el auditor. MAIN exige observación directa y cero alternativas
sin descartar; todo lo dudoso va a CANDIDATES con `why_unverified` y `promote_if`.
`none` y `unknown` no se colapsan: no es lo mismo ejecutado sin resultado que no ejecutado.

## Uso
Pendiente tras 07a.

## Informe de ejemplo
Pendiente: `examples/report.md`.

## Límites
Linux en v1. Sin autenticación, sin explotación, sin túnel, sin persistencia.
El honeypot solo se evalúa contra el host de DMZ resuelto, nunca contra subdominios.

## Estado
245 tests. Tickets 01a–06 cerrados. 07a en curso.
