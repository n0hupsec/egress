# Ticket 10 — RECON_EXT sin paquetes y RESOLVE

SPEC: §7, §10
Tier: P1
Depends on: 09

## Allowed paths
egress/collect/transport.py, egress/collect/recon.py, egress/infer/resolve.py,
tests/test_recon.py, tests/test_resolve.py, tests/fixtures/recon_*.txt,
tests/fixtures/recon_*.html

## Contract
1. Transporte inyectable (url -> respuesta con url final, estado, cabeceras y cuerpo);
   los tests no tocan la red.
2. RECON_EXT sin paquetes: crt.sh, DNS (A/AAAA/CNAME/MX/TXT/NS/SOA), ASN, WHOIS,
   Wayback/CDX, gau, waybackurls, GitHub por dominio e índices con clave.
3. Como visitante, máximo 2 y se prefiere un activo estático conocido a la raíz:
   robots.txt capturando Disallow, sitemap.xml, security.txt, humans.txt,
   /.well-known/, hash de favicon, página 404, cadena TLS y cabeceras.
4. Se siguen redirecciones; una redirección a otro dominio queda fuera de alcance, se
   reporta y no se sondea.
5. Todo subdominio se rankea por interés; 20 en pantalla y el resto tras --all. Dedupe
   por huella (título y firma de cabeceras), un representante por clúster, con tamaño.
6. RESOLVE puntúa señales de origen contra señales de borde, con evidencia por señal y
   probabilidad normalizada. Solo borde se declara y el origen pasa a hipótesis propia.

## Acceptance
1. El transporte falso sirve fixtures y cuenta las llamadas.
2. Una redirección externa se reporta y no se sondea.
3. robots.txt captura las líneas Disallow.
4. El dedupe por huella deja un representante por clúster y anota el tamaño.
5. El rankeo ordena por interés y --all expone el resto.
6. Origen gana con A directo, SAN del certificado y puertos no-CDN.
7. Borde gana con CNAME a CDN, ASN de CDN y cabecera cf-ray.
8. Solo el veredicto de borde declara el origen como hipótesis.
9. Cada señal puntúa con su evidencia y las dos probabilidades suman 1.