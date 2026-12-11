# Ticket 07c — doctor, binarios, interfaz y degradación

SPEC: §5.x, §25
Tier: P2
Depends on: 07a

## Allowed paths
egress/doctor.py, tests/test_doctor.py

## Contract
1. `python -m egress.doctor` comprueba root, interfaz usable, ruta por defecto, presencia
   y versión de gau, waybackurls y curl_cffi, permisos del directorio de artefactos y
   resolución DNS.
2. Sale con 0 si todo está, 1 si falta algo que degrada, 2 si falta algo imprescindible.
3. Imprime la matriz de degradación: qué se pierde sin cada binario, sin root y sin iface.
4. Sin red más allá de la resolución DNS del propio target.
5. Una línea por comprobación, sin colores cuando no hay TTY.

## Acceptance
1. Todo presente: exit 0 y matriz completa.
2. Sin root: exit 2 y la línea de root marcada.
3. Sin gau: exit 1 y "recon_ext degradado a DNS y Wayback".
4. Sin curl_cffi: exit 1 y "sin JA3, p pierde la huella".
5. Cada línea de la matriz tiene su test.
