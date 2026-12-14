[!] degraded: h-ssrf_param-34: the check did not hold
[!] degraded: h-api_base-2: status 401, exists behind auth
[!] degraded: h-api_base-3: status 401, exists behind auth
[!] degraded: h-api_base-4: status 401, exists behind auth
[!] degraded: h-js_endpoint-6: status 404
[!] degraded: h-js_endpoint-7: status 403, may be a WAF or an ACL
[!] degraded: h-js_endpoint-8: status 404
[!] degraded: h-js_endpoint-9: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-10: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-11: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-12: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-13: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-14: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-15: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-16: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-17: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-18: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-19: catch-all 200, same body as the baseline
[!] degraded: h-js_endpoint-21: status 401, exists behind auth
[!] degraded: h-js_endpoint-23: status 401, exists behind auth
[!] degraded: h-js_endpoint-24: status 401, exists behind auth
[!] degraded: h-js_endpoint-25: status 401, exists behind auth
[!] degraded: h-js_endpoint-27: status 401, exists behind auth
[!] degraded: h-js_endpoint-28: status 401, exists behind auth
[!] degraded: /.git/HEAD: catch-all 200, same body as the baseline
[!] degraded: /.env: catch-all 200, same body as the baseline
[!] degraded: /backup.zip: catch-all 200, same body as the baseline

target: http://localhost:4200
ip: 127.0.0.1
profile: onprem_ngfw
noise: normal
budget_used: 28
budget_total: 30
packets: 15
forensic: >=10%
requests_passive: 6
requests_directed: 31
hosts_contacted: 2
footprint: 6 passive, 31 directed, 2 hosts
topology: B
branches: B
honeypot: low
timestamp: 2026-12-14T20:11:59Z
engagement: -
legend: ('[+] means defended in MAIN: a direct observation, no high honeypot and either a', ' preauth signal or an interest >= 70. It does not mean reachable; V1 is inference', ' or a single weak source.')

MAIN
[+] h-api_base-3  V1  interest=64
    api base may front an internal service: http://localhost:8080/api/ofertas
    observed: api_base = http://localhost:8080/api/ofertas [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas'
[+] h-api_base-2  V1  interest=64
    api base may front an internal service: http://localhost:8080/api/articulos
    observed: api_base = http://localhost:8080/api/articulos [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos'
[+] h-api_base-4  V1  interest=64
    api base may front an internal service: http://localhost:8080/api/proveedores
    observed: api_base = http://localhost:8080/api/proveedores [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores'
[+] h-api_base-5  V1  interest=48
    api base may front an internal service: https://dog.ceo/api/breeds/image/random
    observed: api_base = https://dog.ceo/api/breeds/image/random [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://dog.ceo/api/breeds/image/random'
h-js_endpoint-21  V1  interest=43
    endpoint may reach the internal network: http://localhost:8080/api/articulos/search/modelo
    observed: js_endpoint = http://localhost:8080/api/articulos/search/modelo [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos/search/modelo'
h-js_endpoint-23  V1  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo'
h-js_endpoint-27  V1  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/page
    observed: js_endpoint = http://localhost:8080/api/proveedores/page [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/page'
h-js_endpoint-25  V1  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/proveedor [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/proveedor'
h-js_endpoint-28  V1  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/search
    observed: js_endpoint = http://localhost:8080/api/proveedores/search [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/search'
h-js_endpoint-24  V1  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo-proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo-proveedor [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo-proveedor'
h-https_redirect_absent-33  V1  interest=25
    the edge does not force https: http://localhost:4200
    observed: https_redirect_absent = http://localhost:4200 [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the https_redirect_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the http URL now redirects to https
    upgrade: the http URL still answers without a redirect
    open: confirm https_redirect_absent from the lab

    $ curl.exe -sI 'http://localhost:4200'
h-static_asset-30  V1  interest=22
    static asset served under the edge: http://localhost:4200/assets/icons_app-main/eye.svg
    observed: static_asset = http://localhost:4200/assets/icons_app-main/eye.svg [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the static_asset seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the asset answers 404 from the lab
    upgrade: the asset is served from the lab
    open: confirm static_asset from the lab

    $ nc -vz 127.0.0.1 22

CANDIDATES
h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = new
    internal hostname reachable from the DMZ: new
    observed: internal_hostname = new [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'new' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'new'
h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = running
    internal hostname reachable from the DMZ: running
    observed: internal_hostname = running [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'running' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'running'
h-ssrf_param-34  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [http://localhost:4200?next=https://egress.invalid/x 2026-12-14T20:10:53Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'http://localhost:4200?next=https://egress.invalid/x'
h-js_endpoint-7  unknown  interest=26
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:3000/users/check
    endpoint may reach the internal network: http://localhost:3000/users/check
    observed: js_endpoint = http://localhost:3000/users/check [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:3000/users/check'
h-js_endpoint-13  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/home
    endpoint may reach the internal network: http://localhost:4200/home
    observed: js_endpoint = http://localhost:4200/home [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/home'
h-js_endpoint-14  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/offers
    endpoint may reach the internal network: http://localhost:4200/offers
    observed: js_endpoint = http://localhost:4200/offers [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/offers'
h-js_endpoint-16  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/signup
    endpoint may reach the internal network: http://localhost:4200/signup
    observed: js_endpoint = http://localhost:4200/signup [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/signup'
h-js_endpoint-15  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/session
    endpoint may reach the internal network: http://localhost:4200/session
    observed: js_endpoint = http://localhost:4200/session [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/session'
h-js_endpoint-19  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/vendors
    endpoint may reach the internal network: http://localhost:4200/vendors
    observed: js_endpoint = http://localhost:4200/vendors [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/vendors'
h-js_endpoint-9  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/articles
    endpoint may reach the internal network: http://localhost:4200/articles
    observed: js_endpoint = http://localhost:4200/articles [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/articles'
h-js_endpoint-11  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-offer
    endpoint may reach the internal network: http://localhost:4200/create-offer
    observed: js_endpoint = http://localhost:4200/create-offer [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-offer'
h-js_endpoint-12  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-vendor
    endpoint may reach the internal network: http://localhost:4200/create-vendor
    observed: js_endpoint = http://localhost:4200/create-vendor [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-vendor'
h-js_endpoint-18  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-vendor
    endpoint may reach the internal network: http://localhost:4200/update-vendor
    observed: js_endpoint = http://localhost:4200/update-vendor [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-vendor'
h-js_endpoint-10  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-article
    endpoint may reach the internal network: http://localhost:4200/create-article
    observed: js_endpoint = http://localhost:4200/create-article [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-article'
h-js_endpoint-17  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-article
    endpoint may reach the internal network: http://localhost:4200/update-article
    observed: js_endpoint = http://localhost:4200/update-article [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-article'
h-security_header_absent-31  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'http://localhost:4200'
h-version_disclosure-32  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: nginx/1.31.11
    the response discloses a version: server: nginx/1.31.11
    observed: version_disclosure = server: nginx/1.31.11 [http://localhost:4200 2026-12-14T20:10:53Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'http://localhost:4200'
