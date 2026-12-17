[!] main list thin, review candidates
[!] low-confidence run: 0 of 34 in MAIN (0% < 30%)

target: http://localhost:4200/
ip: 127.0.0.1
profile: onprem_ngfw
noise: quiet
client: curl_cffi chrome154 | tls verified | cert SANs unavailable: TLS probe disabled (use --tls-probe)
packets: 6
budget: 10
spent: 0
forensic: none
blocked: -
requests_passive: 6
requests_directed: 0
hosts_contacted: 1
footprint: 6 passive, 0 directed, 1 host
version: 55a3702-dirty
schema: egress-report/3.14
exposure: unknown
honeypot: low
timestamp: 2026-12-17T23:56:19Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: [+] means defended in MAIN: a direct observation, no high honeypot and either a preauth signal or an interest >= 70. It does not mean reachable; V1 is inference or a single weak source.

MAIN

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description     |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | --------------- |
| 1  | api_base               | http://localhost:8080/api/ofertas                            | unknown | 55       | never checked | api base        |
| 2  | api_base               | http://localhost:8080/api/articulos                          | unknown | 55       | never checked | api base        |
| 3  | api_base               | http://localhost:8080/api/proveedores                        | unknown | 55       | never checked | api base        |
| 4  | dns_record             | p7.test                                                      | unknown | 52       | never checked | dns             |
| 5  | js_endpoint            | http://localhost:8080/api/articulos/search/modelo            | unknown | 43       | never checked | endpoint        |
| 6  | dns_record             | t.test                                                       | unknown | 52       | never checked | dns             |
| 7  | js_endpoint            | http://localhost:8080/api/ofertas/articulo                   | unknown | 42       | never checked | endpoint        |
| 8  | js_endpoint            | http://localhost:8080/api/proveedores/page                   | unknown | 42       | never checked | endpoint        |
| 9  | js_endpoint            | http://localhost:8080/api/ofertas/proveedor                  | unknown | 42       | never checked | endpoint        |
| 10 | js_endpoint            | http://localhost:8080/api/proveedores/search                 | unknown | 42       | never checked | endpoint        |
| 11 | js_endpoint            | http://localhost:8080/api/ofertas/articulo-proveedor         | unknown | 42       | never checked | endpoint        |
| 12 | dns_record             | n.invalid                                                    | unknown | 30       | never checked | dns             |
| 13 | api_base               | https://dog.ceo/api/breeds/image/random                      | unknown | 40       | never checked | api base        |
| 14 | js_endpoint            | http://localhost:3000/users/login                            | unknown | 35       | never checked | endpoint        |
| 15 | js_endpoint            | http://localhost:4200/session                                | unknown | 33       | never checked | endpoint        |
| 16 | dns_record             | o.form.invalid                                               | unknown | 30       | never checked | dns             |
| 17 | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter   |
| 18 | dns_record             | this.control.invalid                                         | unknown | 30       | never checked | dns             |
| 19 | js_endpoint            | http://localhost:3000/users                                  | unknown | 26       | never checked | endpoint        |
| 20 | js_endpoint            | http://localhost:3000/users/check                            | unknown | 26       | never checked | endpoint        |
| 21 | https_redirect_absent  | http://localhost:4200/                                       | unknown | 25       | never checked | no https        |
| 22 | js_endpoint            | http://localhost:4200/home                                   | unknown | 22       | never checked | endpoint        |
| 23 | js_endpoint            | http://localhost:4200/offers                                 | unknown | 22       | never checked | endpoint        |
| 24 | js_endpoint            | http://localhost:4200/signup                                 | unknown | 22       | never checked | endpoint        |
| 25 | js_endpoint            | http://localhost:4200/vendors                                | unknown | 22       | never checked | endpoint        |
| 26 | js_endpoint            | http://localhost:4200/articles                               | unknown | 22       | never checked | endpoint        |
| 27 | js_endpoint            | http://localhost:4200/create-offer                           | unknown | 22       | never checked | endpoint        |
| 28 | js_endpoint            | http://localhost:4200/create-vendor                          | unknown | 22       | never checked | endpoint        |
| 29 | js_endpoint            | http://localhost:4200/update-vendor                          | unknown | 22       | never checked | endpoint        |
| 30 | js_endpoint            | http://localhost:4200/create-article                         | unknown | 22       | never checked | endpoint        |
| 31 | js_endpoint            | http://localhost:4200/update-article                         | unknown | 22       | never checked | endpoint        |
| 32 | static_asset           | http://localhost:4200/assets/icons_app-main/eye.svg          | unknown | 22       | never checked | asset           |
| 33 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers |
| 34 | version_disclosure     | server: nginx/1.31.11                                        | unknown | 10       | never checked | version         |

[1] h-api_base-6  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: api_base = http://localhost:8080/api/ofertas
    api base may front an internal service: http://localhost:8080/api/ofertas
    observed: api_base = http://localhost:8080/api/ofertas [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas'
[2] h-api_base-5  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: api_base = http://localhost:8080/api/articulos
    api base may front an internal service: http://localhost:8080/api/articulos
    observed: api_base = http://localhost:8080/api/articulos [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos'
[3] h-api_base-7  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: api_base = http://localhost:8080/api/proveedores
    api base may front an internal service: http://localhost:8080/api/proveedores
    observed: api_base = http://localhost:8080/api/proveedores [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores'
[4] h-internal_hostname-2  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = p7.test
    internal hostname reachable from the DMZ: p7.test
    observed: internal_hostname = p7.test [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'p7.test' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'p7.test'
[5] h-js_endpoint-24  unknown  interest=43
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/articulos/search/modelo
    endpoint may reach the internal network: http://localhost:8080/api/articulos/search/modelo
    observed: js_endpoint = http://localhost:8080/api/articulos/search/modelo [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos/search/modelo'
[6] h-internal_hostname-3  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = t.test
    internal hostname reachable from the DMZ: t.test
    observed: internal_hostname = t.test [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 't.test' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'t.test'
[7] h-js_endpoint-26  unknown  interest=42
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/ofertas/articulo
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo'
[8] h-js_endpoint-30  unknown  interest=42
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/proveedores/page
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/page
    observed: js_endpoint = http://localhost:8080/api/proveedores/page [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/page'
[9] h-js_endpoint-28  unknown  interest=42
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/ofertas/proveedor
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/proveedor [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/proveedor'
[10] h-js_endpoint-31  unknown  interest=42
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/proveedores/search
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/search
    observed: js_endpoint = http://localhost:8080/api/proveedores/search [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/search'
[11] h-js_endpoint-27  unknown  interest=42
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:8080/api/ofertas/articulo-proveedor
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo-proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo-proveedor [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo-proveedor'
[12] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = n.invalid
    internal hostname reachable from the DMZ: n.invalid
    observed: internal_hostname = n.invalid [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'n.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'n.invalid'
[13] h-api_base-8  unknown  interest=40
    why_unverified: heuristic only, never checked from the lab: api_base = https://dog.ceo/api/breeds/image/random [external, not behind the DMZ]
    api base may front an internal service: https://dog.ceo/api/breeds/image/random
    observed: api_base = https://dog.ceo/api/breeds/image/random [external, not behind the DMZ] [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://dog.ceo/api/breeds/image/random'
[14] h-js_endpoint-11  unknown  interest=35
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:3000/users/login
    endpoint may reach the internal network: http://localhost:3000/users/login
    observed: js_endpoint = http://localhost:3000/users/login [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:3000/users/login'
[15] h-js_endpoint-18  unknown  interest=33
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/session
    endpoint may reach the internal network: http://localhost:4200/session
    observed: js_endpoint = http://localhost:4200/session [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/session'
[16] h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = o.form.invalid
    internal hostname reachable from the DMZ: o.form.invalid
    observed: internal_hostname = o.form.invalid [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'o.form.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'o.form.invalid'
[17] h-ssrf_param-37  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [http://localhost:4200/?next=https://egress.invalid/x 2026-12-17T23:56:17Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'http://localhost:4200/?next=https://egress.invalid/x'
[18] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = this.control.invalid
    internal hostname reachable from the DMZ: this.control.invalid
    observed: internal_hostname = this.control.invalid [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'this.control.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'this.control.invalid'
[19] h-js_endpoint-9  unknown  interest=26
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:3000/users
    endpoint may reach the internal network: http://localhost:3000/users
    observed: js_endpoint = http://localhost:3000/users [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:3000/users'
[20] h-js_endpoint-10  unknown  interest=26
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:3000/users/check
    endpoint may reach the internal network: http://localhost:3000/users/check
    observed: js_endpoint = http://localhost:3000/users/check [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:3000/users/check'
[21] h-https_redirect_absent-36  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: https_redirect_absent = http://localhost:4200/
    the edge does not force https: http://localhost:4200/
    observed: https_redirect_absent = http://localhost:4200/ [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the https_redirect_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the http URL now redirects to https
    upgrade: the http URL still answers without a redirect
    open: confirm https_redirect_absent from the lab

    $ curl.exe -sI 'http://localhost:4200/'
[22] h-js_endpoint-16  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/home
    endpoint may reach the internal network: http://localhost:4200/home
    observed: js_endpoint = http://localhost:4200/home [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/home'
[23] h-js_endpoint-17  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/offers
    endpoint may reach the internal network: http://localhost:4200/offers
    observed: js_endpoint = http://localhost:4200/offers [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/offers'
[24] h-js_endpoint-19  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/signup
    endpoint may reach the internal network: http://localhost:4200/signup
    observed: js_endpoint = http://localhost:4200/signup [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/signup'
[25] h-js_endpoint-22  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/vendors
    endpoint may reach the internal network: http://localhost:4200/vendors
    observed: js_endpoint = http://localhost:4200/vendors [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/vendors'
[26] h-js_endpoint-12  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/articles
    endpoint may reach the internal network: http://localhost:4200/articles
    observed: js_endpoint = http://localhost:4200/articles [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/articles'
[27] h-js_endpoint-14  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-offer
    endpoint may reach the internal network: http://localhost:4200/create-offer
    observed: js_endpoint = http://localhost:4200/create-offer [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-offer'
[28] h-js_endpoint-15  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-vendor
    endpoint may reach the internal network: http://localhost:4200/create-vendor
    observed: js_endpoint = http://localhost:4200/create-vendor [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-vendor'
[29] h-js_endpoint-21  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-vendor
    endpoint may reach the internal network: http://localhost:4200/update-vendor
    observed: js_endpoint = http://localhost:4200/update-vendor [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-vendor'
[30] h-js_endpoint-13  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-article
    endpoint may reach the internal network: http://localhost:4200/create-article
    observed: js_endpoint = http://localhost:4200/create-article [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-article'
[31] h-js_endpoint-20  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-article
    endpoint may reach the internal network: http://localhost:4200/update-article
    observed: js_endpoint = http://localhost:4200/update-article [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-article'
[32] h-static_asset-33  unknown  interest=22
    why_unverified: failed validation
    static asset served under the edge: http://localhost:4200/assets/icons_app-main/eye.svg
    observed: static_asset = http://localhost:4200/assets/icons_app-main/eye.svg [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the static_asset seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the asset answers 404 from the lab
    upgrade: the asset is served from the lab
    open: confirm static_asset from the lab

    $ nc -vz 127.0.0.1 22
[33] h-security_header_absent-34  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'http://localhost:4200/'
[34] h-version_disclosure-35  unknown  interest=10
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: nginx/1.31.11
    the response discloses a version: server: nginx/1.31.11
    observed: version_disclosure = server: nginx/1.31.11 [http://localhost:4200/ 2026-12-17T23:56:17Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'http://localhost:4200/'

DEGRADED (1)
  [!] cert SANs unavailable: TLS probe disabled (use --tls-probe)
