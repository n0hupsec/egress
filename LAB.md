# Validacion en laboratorio

La herramienta aconseja; el laboratorio decide. Esta checklist se recorre entera antes de
dar por buena una corrida.

## Preparacion

- DMZ aislada, una sola URL de entrada, sin acceso desde el auditor a la red interna.
- egress instalado con `pip install -e .` y `egress doctor` en verde.
- Perfil de opsec elegido y anotado; presupuesto y tope duro registrados.
- Reloj del auditor sincronizado: los sellos temporales se comparan despues.

## Captura

- Salida md y json de la misma corrida guardadas sin editar.
- Copia de la cache de HTML/JS con la que se ejecuto ANALYZE.
- Volcado de `id`, rutas, interfaces y resolv.conf del host de DMZ.
- Sello temporal de inicio y fin, y comando exacto empleado.

## Criterios

- Todo elemento MAIN se prueba a mano desde otro entorno y con su comando.
- MAIN sin observacion directa invalida la corrida.
- Veracidad asignada igual o menor que la observada al reproducir.
- Avisos de confianza revisados: main corto y baja confianza no se ignoran.
- Un veredicto de borde debe traer el origen como hipotesis, nunca como hecho.

## Invalidan la corrida

- Cambios en la DMZ durante la ventana de captura.
- Sondeo sin presupuesto declarado o por encima del tope duro.
- MAIN con evidencia solo heuristica.
- Redirecciones fuera de alcance sondeadas.

## Registro

- Fecha, perfil, presupuesto consumido, paquetes emitidos y rastro forense estimado.
- Diferencias entre lo esperado y lo observado, con su motivo.
- Firma del auditor y version exacta de la herramienta.