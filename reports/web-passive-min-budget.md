[!] main list thin, review candidates
[!] low-confidence run: 0 of 28 in MAIN (0% < 30%)

target: https://n0hupsec.github.io/
ip: 185.199.108.153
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
version: dbb7e50-dirty
schema: egress-report/3.14
exposure: edge
honeypot: unknown
timestamp: 2026-12-18T11:00:07Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: [+] means defended in MAIN: a direct observation, no high honeypot and either a preauth signal or an interest >= 70. It does not mean reachable; V1 is inference or a single weak source.

MAIN

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description              |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | ------------------------ |
| 1  | dns_record             | jump.corp.local                                              | unknown | 59       | never checked | dns                      |
| 2  | api_base               | https://n0hupsec.github.io/api/v1/users                      | unknown | 58       | never checked | api base                 |
| 3  | dns_record             | api.staging.corp.local                                       | unknown | 55       | never checked | dns                      |
| 4  | api_base               | /api/v2/missing                                              | unknown | 55       | never checked | api base                 |
| 5  | api_base               | /api/v2/search.json                                          | unknown | 55       | never checked | api base                 |
| 6  | dns_record             | db01.corp.local                                              | unknown | 52       | never checked | dns                      |
| 7  | disallowed_path        | /admin                                                       | unknown | 50       | never checked | robots                   |
| 8  | dns_record             | staging.corp.local                                           | unknown | 52       | never checked | dns                      |
| 9  | disallowed_path        | /backup                                                      | unknown | 50       | never checked | robots                   |
| 10 | js_endpoint            | https://n0hupsec.github.io/app.js                            | unknown | 38       | never checked | endpoint                 |
| 11 | js_endpoint            | https://n0hupsec.github.io/public                            | unknown | 38       | never checked | endpoint                 |
| 12 | dns_record             | 10.0.0.5                                                     | unknown | 30       | never checked | dns                      |
| 13 | html_comment           | /admin/report                                                | unknown | 35       | never checked | comment                  |
| 14 | js_endpoint            | https://n0hupsec.github.io/about.html                        | unknown | 34       | never checked | declared in security.txt |
| 15 | dns_record             | corp.local                                                   | unknown | 30       | never checked | dns                      |
| 16 | secret_candidate       | Kd9fQ2mLp7XzQ8vN4tRb                                         | unknown | 30       | never checked | candidate secret         |
| 17 | dns_record             | fd00::1                                                      | unknown | 30       | never checked | dns                      |
| 18 | secret_candidate       | sk_live_4Qm2Xr9Tb1Vn                                         | unknown | 30       | never checked | candidate secret         |
| 19 | dns_record             | fileserver01.corp.local                                      | unknown | 30       | never checked | dns                      |
| 20 | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter            |
| 21 | proxy_header           | x-served-by: cache-toj-leto2350060-TOJ                       | unknown | 27       | never checked | proxy header             |
| 22 | proxy_header           | x-served-by: cache-toj-leto2350026-TOJ                       | unknown | 27       | never checked | proxy header             |
| 23 | proxy_header           | x-served-by: cache-toj-leto2350034-TOJ                       | unknown | 27       | never checked | proxy header             |
| 24 | proxy_header           | x-served-by: cache-toj-leto2350073-TOJ                       | unknown | 27       | never checked | proxy header             |
| 25 | proxy_header           | x-served-by: cache-toj-leto2350068-TOJ                       | unknown | 25       | never checked | proxy header             |
| 26 | version_disclosure     | server: GitHub.com                                           | unknown | 25       | never checked | version                  |
| 27 | js_endpoint            | https://api.staging.corp.local/health                        | unknown | 22       | never checked | endpoint                 |
| 28 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers          |

[1] h-internal_hostname-6  unknown  interest=59
    why_unverified: heuristic only, never checked from the lab: internal_hostname = jump.corp.local
    internal hostname reachable from the DMZ: jump.corp.local
    observed: internal_hostname = jump.corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'jump.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'jump.corp.local'
[2] h-api_base-10  unknown  interest=58
    why_unverified: heuristic only, never checked from the lab: api_base = https://n0hupsec.github.io/api/v1/users
    api base may front an internal service: https://n0hupsec.github.io/api/v1/users
    observed: api_base = https://n0hupsec.github.io/api/v1/users [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/api/v1/users'
[3] h-internal_hostname-1  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: internal_hostname = api.staging.corp.local
    internal hostname reachable from the DMZ: api.staging.corp.local
    observed: internal_hostname = api.staging.corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'api.staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'api.staging.corp.local'
[4] h-api_base-8  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: api_base = /api/v2/missing
    api base may front an internal service: /api/v2/missing
    observed: api_base = /api/v2/missing [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/api/v2/missing'
[5] h-api_base-9  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: api_base = /api/v2/search.json
    api base may front an internal service: /api/v2/search.json
    observed: api_base = /api/v2/search.json [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/api/v2/search.json'
[6] h-internal_hostname-3  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = db01.corp.local
    internal hostname reachable from the DMZ: db01.corp.local
    observed: internal_hostname = db01.corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'db01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'db01.corp.local'
[7] h-disallowed_path-11  unknown  interest=50
    why_unverified: heuristic only, never checked from the lab: disallowed_path = /admin
    disallowed path may be unprotected: /admin
    observed: disallowed_path = /admin [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm disallowed_path from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/admin'
[8] h-internal_hostname-7  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = staging.corp.local
    internal hostname reachable from the DMZ: staging.corp.local
    observed: internal_hostname = staging.corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'staging.corp.local'
[9] h-disallowed_path-12  unknown  interest=50
    why_unverified: heuristic only, never checked from the lab: disallowed_path = /backup
    disallowed path may be unprotected: /backup
    observed: disallowed_path = /backup [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm disallowed_path from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/backup'
[10] h-js_endpoint-25  unknown  interest=38
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://n0hupsec.github.io/app.js
    endpoint may reach the internal network: https://n0hupsec.github.io/app.js
    observed: js_endpoint = https://n0hupsec.github.io/app.js [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/app.js'
[11] h-js_endpoint-27  unknown  interest=38
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://n0hupsec.github.io/public
    endpoint may reach the internal network: https://n0hupsec.github.io/public
    observed: js_endpoint = https://n0hupsec.github.io/public [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/public'
[12] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = 10.0.0.5
    internal hostname reachable from the DMZ: 10.0.0.5
    observed: internal_hostname = 10.0.0.5 [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name '10.0.0.5' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'10.0.0.5'
[13] h-html_comment-13  unknown  interest=35
    why_unverified: heuristic only, never checked from the lab: html_comment = /admin/report
    comment mentions an internal path: /admin/report
    observed: html_comment = /admin/report [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the html_comment seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the body lacks the comment
    upgrade: the body carries the same comment
    open: confirm html_comment from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/admin/report'
[14] h-js_endpoint-19  unknown  interest=34
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://n0hupsec.github.io/about.html
    endpoint may reach the internal network: https://n0hupsec.github.io/about.html
    declared: https://n0hupsec.github.io/security.txt
    observed: js_endpoint = https://n0hupsec.github.io/about.html [https://n0hupsec.github.io/security.txt 2026-12-18T11:00:01Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/about.html'
[15] h-internal_hostname-2  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = corp.local
    internal hostname reachable from the DMZ: corp.local
    observed: internal_hostname = corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'corp.local'
[16] h-secret_candidate-16  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb
    candidate secret may unlock a crossing: Kd9fQ2mLp7XzQ8vN4tRb
    observed: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'Kd9fQ2mLp7XzQ8vN4tRb'
[17] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fd00::1
    internal hostname reachable from the DMZ: fd00::1
    observed: internal_hostname = fd00::1 [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fd00::1' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fd00::1'
[18] h-secret_candidate-17  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = sk_live_4Qm2Xr9Tb1Vn
    candidate secret may unlock a crossing: sk_live_4Qm2Xr9Tb1Vn
    observed: secret_candidate = sk_live_4Qm2Xr9Tb1Vn [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'sk_live_4Qm2Xr9Tb1Vn'
[19] h-internal_hostname-5  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fileserver01.corp.local
    internal hostname reachable from the DMZ: fileserver01.corp.local
    observed: internal_hostname = fileserver01.corp.local [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fileserver01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fileserver01.corp.local'
[20] h-ssrf_param-36  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [https://n0hupsec.github.io/?next=https://egress.invalid/x 2026-12-18T11:00:01Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/?next=https://egress.invalid/x'
[21] h-proxy_header-29  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350060-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350060-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350060-TOJ [https://n0hupsec.github.io/app.js 2026-12-18T11:00:01Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/app.js'
[22] h-proxy_header-30  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350026-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350026-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350026-TOJ [https://n0hupsec.github.io/robots.txt 2026-12-18T11:00:01Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/robots.txt'
[23] h-proxy_header-31  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350034-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350034-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350034-TOJ [https://n0hupsec.github.io/sitemap.xml 2026-12-18T11:00:01Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/sitemap.xml'
[24] h-proxy_header-32  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350073-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350073-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350073-TOJ [https://n0hupsec.github.io/security.txt 2026-12-18T11:00:01Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/security.txt'
[25] h-proxy_header-28  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350068-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350068-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350068-TOJ [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[26] h-version_disclosure-34  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: GitHub.com
    the response discloses a version: server: GitHub.com
    observed: version_disclosure = server: GitHub.com [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[27] h-js_endpoint-18  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://api.staging.corp.local/health
    endpoint may reach the internal network: https://api.staging.corp.local/health
    observed: js_endpoint = https://api.staging.corp.local/health [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://api.staging.corp.local/health'
[28] h-security_header_absent-33  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options [https://n0hupsec.github.io/ 2026-12-18T11:00:01Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'

DEGRADED (1)
  [!] cert SANs unavailable: TLS probe disabled (use --tls-probe)
