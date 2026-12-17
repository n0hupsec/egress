target: http://localhost:4200/
ip: 127.0.0.1
profile: onprem_ngfw
noise: normal
client: curl_cffi chrome154 | tls verified
packets: 41
forensic: 100%
requests_passive: 6
requests_directed: 34
hosts_contacted: 1
footprint: 6 passive, 34 directed, 1 host
version: 4eeeee5
schema: egress-report/3.14
exposure: unknown
honeypot: low
timestamp: 2026-12-16T14:03:42Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: [+] means defended in MAIN: a direct observation, no high honeypot and either a preauth signal or an interest >= 70. It does not mean reachable; V1 is inference or a single weak source.

MAIN
| #  | kind                  | value                                                | grade | interest | why       | description |
| -- | --------------------- | ---------------------------------------------------- | ----- | -------- | --------- | ----------- |
| 1  | api_base              | http://localhost:8080/api/ofertas                    | V2    | 69       | confirmed | api base    |
| 2  | api_base              | http://localhost:8080/api/articulos                  | V2    | 69       | confirmed | api base    |
| 3  | api_base              | http://localhost:8080/api/proveedores                | V2    | 69       | confirmed | api base    |
| 4  | js_endpoint           | http://localhost:8080/api/articulos/search/modelo    | V2    | 43       | confirmed | endpoint    |
| 5  | js_endpoint           | http://localhost:8080/api/ofertas/articulo           | V2    | 41       | confirmed | endpoint    |
| 6  | js_endpoint           | http://localhost:8080/api/proveedores/page           | V2    | 41       | confirmed | endpoint    |
| 7  | js_endpoint           | http://localhost:8080/api/ofertas/proveedor          | V2    | 41       | confirmed | endpoint    |
| 8  | js_endpoint           | http://localhost:8080/api/proveedores/search         | V2    | 41       | confirmed | endpoint    |
| 9  | js_endpoint           | http://localhost:8080/api/ofertas/articulo-proveedor | V2    | 41       | confirmed | endpoint    |
| 10 | https_redirect_absent | http://localhost:4200/                               | V2    | 25       | confirmed | no https    |
| 11 | static_asset          | http://localhost:4200/assets/icons_app-main/eye.svg  | V2    | 22       | confirmed | asset       |

[32m[1] [+] h-api_base-6[0m  V2  interest=69
    api base may front an internal service: http://localhost:8080/api/ofertas
    observed: api_base = http://localhost:8080/api/ofertas [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas'
[32m[2] [+] h-api_base-5[0m  V2  interest=69
    api base may front an internal service: http://localhost:8080/api/articulos
    observed: api_base = http://localhost:8080/api/articulos [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos'
[32m[3] [+] h-api_base-7[0m  V2  interest=69
    api base may front an internal service: http://localhost:8080/api/proveedores
    observed: api_base = http://localhost:8080/api/proveedores [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores'
[4] h-js_endpoint-24  V2  interest=43
    endpoint may reach the internal network: http://localhost:8080/api/articulos/search/modelo
    observed: js_endpoint = http://localhost:8080/api/articulos/search/modelo [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/articulos/search/modelo'
[5] h-js_endpoint-26  V2  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo'
[6] h-js_endpoint-30  V2  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/page
    observed: js_endpoint = http://localhost:8080/api/proveedores/page [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/page'
[7] h-js_endpoint-28  V2  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/proveedor [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/proveedor'
[8] h-js_endpoint-31  V2  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/proveedores/search
    observed: js_endpoint = http://localhost:8080/api/proveedores/search [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/proveedores/search'
[9] h-js_endpoint-27  V2  interest=41
    endpoint may reach the internal network: http://localhost:8080/api/ofertas/articulo-proveedor
    observed: js_endpoint = http://localhost:8080/api/ofertas/articulo-proveedor [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:8080/api/ofertas/articulo-proveedor'
[10] h-https_redirect_absent-36  V2  interest=25
    the edge does not force https: http://localhost:4200/
    observed: https_redirect_absent = http://localhost:4200/ [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the https_redirect_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the http URL now redirects to https
    upgrade: the http URL still answers without a redirect
    open: confirm https_redirect_absent from the lab

    $ curl.exe -sI 'http://localhost:4200/'
[11] h-static_asset-33  V2  interest=22
    static asset served under the edge: http://localhost:4200/assets/icons_app-main/eye.svg
    observed: static_asset = http://localhost:4200/assets/icons_app-main/eye.svg [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the static_asset seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the asset answers 404 from the lab
    upgrade: the asset is served from the lab
    open: confirm static_asset from the lab

    $ nc -vz 127.0.0.1 22

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description     |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | --------------- |
| 1  | dns_record             | p7.test                                                      | unknown | 52       | never checked | dns             |
| 2  | dns_record             | t.test                                                       | unknown | 52       | never checked | dns             |
| 3  | api_base               | https://dog.ceo/api/breeds/image/random                      | unknown | 40       | never checked | api base        |
| 4  | js_endpoint            | http://localhost:4200/session                                | unknown | 33       | never checked | endpoint        |
| 5  | dns_record             | n.invalid                                                    | unknown | 30       | never checked | dns             |
| 6  | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter   |
| 7  | dns_record             | o.form.invalid                                               | unknown | 30       | never checked | dns             |
| 8  | js_endpoint            | http://localhost:3000/users/check                            | unknown | 26       | never checked | endpoint        |
| 9  | dns_record             | this.control.invalid                                         | unknown | 30       | never checked | dns             |
| 10 | js_endpoint            | http://localhost:4200/home                                   | unknown | 22       | never checked | endpoint        |
| 11 | js_endpoint            | http://localhost:4200/offers                                 | unknown | 22       | never checked | endpoint        |
| 12 | js_endpoint            | http://localhost:4200/signup                                 | unknown | 22       | never checked | endpoint        |
| 13 | js_endpoint            | http://localhost:4200/vendors                                | unknown | 22       | never checked | endpoint        |
| 14 | js_endpoint            | http://localhost:4200/articles                               | unknown | 22       | never checked | endpoint        |
| 15 | js_endpoint            | http://localhost:4200/create-offer                           | unknown | 22       | never checked | endpoint        |
| 16 | js_endpoint            | http://localhost:4200/create-vendor                          | unknown | 22       | never checked | endpoint        |
| 17 | js_endpoint            | http://localhost:4200/update-vendor                          | unknown | 22       | never checked | endpoint        |
| 18 | js_endpoint            | http://localhost:4200/create-article                         | unknown | 22       | never checked | endpoint        |
| 19 | js_endpoint            | http://localhost:4200/update-article                         | unknown | 22       | never checked | endpoint        |
| 20 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers |
| 21 | version_disclosure     | server: nginx/1.31.11                                        | unknown | 10       | never checked | version         |

[12] h-internal_hostname-2  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = p7.test
    internal hostname reachable from the DMZ: p7.test
    observed: internal_hostname = p7.test [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'p7.test' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'p7.test'
[13] h-internal_hostname-3  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = t.test
    internal hostname reachable from the DMZ: t.test
    observed: internal_hostname = t.test [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 't.test' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'t.test'
[14] h-api_base-8  unknown  interest=40
    why_unverified: heuristic only, never checked from the lab: api_base = https://dog.ceo/api/breeds/image/random [external, not behind the DMZ]
    api base may front an internal service: https://dog.ceo/api/breeds/image/random
    observed: api_base = https://dog.ceo/api/breeds/image/random [external, not behind the DMZ] [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://dog.ceo/api/breeds/image/random'
[15] h-js_endpoint-18  unknown  interest=33
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/session
    endpoint may reach the internal network: http://localhost:4200/session
    observed: js_endpoint = http://localhost:4200/session [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/session'
[16] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = n.invalid
    internal hostname reachable from the DMZ: n.invalid
    observed: internal_hostname = n.invalid [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'n.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'n.invalid'
[17] h-ssrf_param-37  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [http://localhost:4200/?next=https://egress.invalid/x 2026-12-16T14:03:04Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'http://localhost:4200/?next=https://egress.invalid/x'
[18] h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = o.form.invalid
    internal hostname reachable from the DMZ: o.form.invalid
    observed: internal_hostname = o.form.invalid [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'o.form.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'o.form.invalid'
[19] h-js_endpoint-10  unknown  interest=26
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:3000/users/check
    endpoint may reach the internal network: http://localhost:3000/users/check
    observed: js_endpoint = http://localhost:3000/users/check [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:3000/users/check'
[20] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = this.control.invalid
    internal hostname reachable from the DMZ: this.control.invalid
    observed: internal_hostname = this.control.invalid [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'this.control.invalid' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'this.control.invalid'
[21] h-js_endpoint-16  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/home
    endpoint may reach the internal network: http://localhost:4200/home
    observed: js_endpoint = http://localhost:4200/home [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/home'
[22] h-js_endpoint-17  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/offers
    endpoint may reach the internal network: http://localhost:4200/offers
    observed: js_endpoint = http://localhost:4200/offers [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/offers'
[23] h-js_endpoint-19  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/signup
    endpoint may reach the internal network: http://localhost:4200/signup
    observed: js_endpoint = http://localhost:4200/signup [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/signup'
[24] h-js_endpoint-22  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/vendors
    endpoint may reach the internal network: http://localhost:4200/vendors
    observed: js_endpoint = http://localhost:4200/vendors [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/vendors'
[25] h-js_endpoint-12  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/articles
    endpoint may reach the internal network: http://localhost:4200/articles
    observed: js_endpoint = http://localhost:4200/articles [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/articles'
[26] h-js_endpoint-14  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-offer
    endpoint may reach the internal network: http://localhost:4200/create-offer
    observed: js_endpoint = http://localhost:4200/create-offer [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-offer'
[27] h-js_endpoint-15  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-vendor
    endpoint may reach the internal network: http://localhost:4200/create-vendor
    observed: js_endpoint = http://localhost:4200/create-vendor [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-vendor'
[28] h-js_endpoint-21  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-vendor
    endpoint may reach the internal network: http://localhost:4200/update-vendor
    observed: js_endpoint = http://localhost:4200/update-vendor [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-vendor'
[29] h-js_endpoint-13  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/create-article
    endpoint may reach the internal network: http://localhost:4200/create-article
    observed: js_endpoint = http://localhost:4200/create-article [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/create-article'
[30] h-js_endpoint-20  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://localhost:4200/update-article
    endpoint may reach the internal network: http://localhost:4200/update-article
    observed: js_endpoint = http://localhost:4200/update-article [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://localhost:4200/update-article'
[31] h-security_header_absent-34  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, strict-transport-security, x-content-type-options, x-frame-options [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'http://localhost:4200/'
[32] h-version_disclosure-35  unknown  interest=10
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: nginx/1.31.11
    the response discloses a version: server: nginx/1.31.11
    observed: version_disclosure = server: nginx/1.31.11 [http://localhost:4200/ 2026-12-16T14:03:04Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'http://localhost:4200/'

DEGRADED (30)
  [!] scope: localhost
  [!] h-api_base-5: status 401, exists behind auth
  [!] h-api_base-6: status 401, exists behind auth
  [!] h-api_base-7: status 401, exists behind auth
  [!] h-api_base-8: out of scope
  [!] h-js_endpoint-9: status 404
  [!] h-js_endpoint-10: status 403, may be a WAF or an ACL
  [!] h-js_endpoint-11: status 404
  [!] h-js_endpoint-12: catch-all 200, same body as the baseline
  [!] h-js_endpoint-13: catch-all 200, same body as the baseline
  [!] h-js_endpoint-14: catch-all 200, same body as the baseline
  [!] h-js_endpoint-15: catch-all 200, same body as the baseline
  [!] h-js_endpoint-16: catch-all 200, same body as the baseline
  [!] h-js_endpoint-17: catch-all 200, same body as the baseline
  [!] h-js_endpoint-18: catch-all 200, same body as the baseline
  [!] h-js_endpoint-19: catch-all 200, same body as the baseline
  [!] h-js_endpoint-20: catch-all 200, same body as the baseline
  [!] h-js_endpoint-21: catch-all 200, same body as the baseline
  [!] h-js_endpoint-22: catch-all 200, same body as the baseline
  [!] h-js_endpoint-24: status 401, exists behind auth
  [!] h-js_endpoint-26: status 401, exists behind auth
  [!] h-js_endpoint-27: status 401, exists behind auth
  [!] h-js_endpoint-28: status 401, exists behind auth
  [!] h-js_endpoint-30: status 401, exists behind auth
  [!] h-js_endpoint-31: status 401, exists behind auth
  [!] /.git/HEAD: catch-all 200, same body as the baseline
  [!] /.env: catch-all 200, same body as the baseline
  [!] /backup.zip: catch-all 200, same body as the baseline
  [!] /actuator/env: catch-all 200, same body as the baseline
  [!] /v2/api-docs: catch-all 200, same body as the baseline
