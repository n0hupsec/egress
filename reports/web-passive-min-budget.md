[!] main list thin, review candidates
[!] low-confidence run: 0 of 25 in MAIN (0% < 30%)

target: http://n0hupsec.github.io
ip: 185.199.111.153
profile: onprem_ngfw
noise: quiet
client: curl_cffi chrome154 | tls verified
packets: 7
forensic: none
requests_passive: 6
requests_directed: 0
hosts_contacted: 1
footprint: 6 passive, 0 directed, 1 host
version: 4eeeee5
schema: egress-report/3.14
exposure: edge
honeypot: unknown
timestamp: 2026-12-16T14:03:55Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: [+] means defended in MAIN: a direct observation, no high honeypot and either a preauth signal or an interest >= 70. It does not mean reachable; V1 is inference or a single weak source.

MAIN

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description              |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | ------------------------ |
| 1  | dns_record             | jump.corp.local                                              | unknown | 59       | never checked | dns                      |
| 2  | api_base               | https://n0hupsec.github.io/api/v1/users                      | unknown | 58       | never checked | api base                 |
| 3  | dns_record             | db01.corp.local                                              | unknown | 52       | never checked | dns                      |
| 4  | disallowed_path        | /admin                                                       | unknown | 50       | never checked | robots                   |
| 5  | dns_record             | staging.corp.local                                           | unknown | 52       | never checked | dns                      |
| 6  | disallowed_path        | /backup                                                      | unknown | 50       | never checked | robots                   |
| 7  | https_redirect_absent  | http://n0hupsec.github.io                                    | unknown | 41       | never checked | no https                 |
| 8  | js_endpoint            | http://n0hupsec.github.io/public                             | unknown | 38       | never checked | endpoint                 |
| 9  | dns_record             | 10.0.0.5                                                     | unknown | 30       | never checked | dns                      |
| 10 | js_endpoint            | https://n0hupsec.github.io/app.js                            | unknown | 38       | never checked | endpoint                 |
| 11 | html_comment           | /admin/report                                                | unknown | 35       | never checked | comment                  |
| 12 | js_endpoint            | https://n0hupsec.github.io/about.html                        | unknown | 34       | never checked | declared in security.txt |
| 13 | dns_record             | corp.local                                                   | unknown | 30       | never checked | dns                      |
| 14 | secret_candidate       | Kd9fQ2mLp7XzQ8vN4tRb                                         | unknown | 30       | never checked | candidate secret         |
| 15 | dns_record             | fd00::1                                                      | unknown | 30       | never checked | dns                      |
| 16 | secret_candidate       | sk_live_4Qm2Xr9Tb1Vn                                         | unknown | 30       | never checked | candidate secret         |
| 17 | dns_record             | fileserver01.corp.local                                      | unknown | 30       | never checked | dns                      |
| 18 | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter            |
| 19 | proxy_header           | x-served-by: cache-toj-leto2350044-TOJ                       | unknown | 27       | never checked | proxy header             |
| 20 | proxy_header           | x-served-by: cache-toj-leto2350077-TOJ                       | unknown | 27       | never checked | proxy header             |
| 21 | proxy_header           | x-served-by: cache-mad22082-MAD                              | unknown | 27       | never checked | proxy header             |
| 22 | proxy_header           | x-served-by: cache-toj-leto2350029-TOJ                       | unknown | 27       | never checked | proxy header             |
| 23 | proxy_header           | x-served-by: cache-mad2200090-MAD                            | unknown | 25       | never checked | proxy header             |
| 24 | version_disclosure     | server: GitHub.com                                           | unknown | 25       | never checked | version                  |
| 25 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers          |

[1] h-internal_hostname-5  unknown  interest=59
    why_unverified: heuristic only, never checked from the lab: internal_hostname = jump.corp.local
    internal hostname reachable from the DMZ: jump.corp.local
    observed: internal_hostname = jump.corp.local [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'jump.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'jump.corp.local'
[2] h-api_base-7  unknown  interest=58
    why_unverified: heuristic only, never checked from the lab: api_base = https://n0hupsec.github.io/api/v1/users
    api base may front an internal service: https://n0hupsec.github.io/api/v1/users
    observed: api_base = https://n0hupsec.github.io/api/v1/users [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/api/v1/users'
[3] h-internal_hostname-2  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = db01.corp.local
    internal hostname reachable from the DMZ: db01.corp.local
    observed: internal_hostname = db01.corp.local [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'db01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'db01.corp.local'
[4] h-disallowed_path-8  unknown  interest=50
    why_unverified: heuristic only, never checked from the lab: disallowed_path = /admin
    disallowed path may be unprotected: /admin
    observed: disallowed_path = /admin [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm disallowed_path from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://n0hupsec.github.io/admin'
[5] h-internal_hostname-6  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = staging.corp.local
    internal hostname reachable from the DMZ: staging.corp.local
    observed: internal_hostname = staging.corp.local [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'staging.corp.local'
[6] h-disallowed_path-9  unknown  interest=50
    why_unverified: heuristic only, never checked from the lab: disallowed_path = /backup
    disallowed path may be unprotected: /backup
    observed: disallowed_path = /backup [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm disallowed_path from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://n0hupsec.github.io/backup'
[7] h-https_redirect_absent-30  unknown  interest=41
    why_unverified: heuristic only, never checked from the lab: https_redirect_absent = http://n0hupsec.github.io
    the edge does not force https: http://n0hupsec.github.io
    observed: https_redirect_absent = http://n0hupsec.github.io [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the https_redirect_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the http URL now redirects to https
    upgrade: the http URL still answers without a redirect
    open: confirm https_redirect_absent from the lab

    $ curl.exe -sI 'http://n0hupsec.github.io'
[8] h-js_endpoint-18  unknown  interest=38
    why_unverified: heuristic only, never checked from the lab: js_endpoint = http://n0hupsec.github.io/public
    endpoint may reach the internal network: http://n0hupsec.github.io/public
    observed: js_endpoint = http://n0hupsec.github.io/public [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'http://n0hupsec.github.io/public'
[9] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = 10.0.0.5
    internal hostname reachable from the DMZ: 10.0.0.5
    observed: internal_hostname = 10.0.0.5 [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name '10.0.0.5' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'10.0.0.5'
[10] h-js_endpoint-21  unknown  interest=38
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://n0hupsec.github.io/app.js
    endpoint may reach the internal network: https://n0hupsec.github.io/app.js
    observed: js_endpoint = https://n0hupsec.github.io/app.js [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/app.js'
[11] h-html_comment-10  unknown  interest=35
    why_unverified: heuristic only, never checked from the lab: html_comment = /admin/report
    comment mentions an internal path: /admin/report
    observed: html_comment = /admin/report [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the html_comment seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the body lacks the comment
    upgrade: the body carries the same comment
    open: confirm html_comment from the lab

    $ curl.exe -s 'http://n0hupsec.github.io/admin/report'
[12] h-js_endpoint-19  unknown  interest=34
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://n0hupsec.github.io/about.html
    endpoint may reach the internal network: https://n0hupsec.github.io/about.html
    declared: https://n0hupsec.github.io/security.txt
    observed: js_endpoint = https://n0hupsec.github.io/about.html [https://n0hupsec.github.io/security.txt 2026-12-16T14:03:42Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/about.html'
[13] h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = corp.local
    internal hostname reachable from the DMZ: corp.local
    observed: internal_hostname = corp.local [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'corp.local'
[14] h-secret_candidate-13  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb
    candidate secret may unlock a crossing: Kd9fQ2mLp7XzQ8vN4tRb
    observed: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'Kd9fQ2mLp7XzQ8vN4tRb'
[15] h-internal_hostname-3  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fd00::1
    internal hostname reachable from the DMZ: fd00::1
    observed: internal_hostname = fd00::1 [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fd00::1' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fd00::1'
[16] h-secret_candidate-14  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = sk_live_4Qm2Xr9Tb1Vn
    candidate secret may unlock a crossing: sk_live_4Qm2Xr9Tb1Vn
    observed: secret_candidate = sk_live_4Qm2Xr9Tb1Vn [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'sk_live_4Qm2Xr9Tb1Vn'
[17] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fileserver01.corp.local
    internal hostname reachable from the DMZ: fileserver01.corp.local
    observed: internal_hostname = fileserver01.corp.local [http://n0hupsec.github.io 2026-12-16T14:03:42Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fileserver01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fileserver01.corp.local'
[18] h-ssrf_param-31  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [https://n0hupsec.github.io/?next=https://egress.invalid/x 2026-12-16T14:03:42Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/?next=https://egress.invalid/x'
[19] h-proxy_header-26  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350044-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350044-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350044-TOJ [https://n0hupsec.github.io/humans.txt 2026-12-16T14:03:42Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/humans.txt'
[20] h-proxy_header-23  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350077-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350077-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350077-TOJ [https://n0hupsec.github.io/robots.txt 2026-12-16T14:03:42Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/robots.txt'
[21] h-proxy_header-24  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad22082-MAD
    a proxy header names its backend: x-served-by: cache-mad22082-MAD
    observed: proxy_header = x-served-by: cache-mad22082-MAD [https://n0hupsec.github.io/sitemap.xml 2026-12-16T14:03:42Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/sitemap.xml'
[22] h-proxy_header-25  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350029-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350029-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350029-TOJ [https://n0hupsec.github.io/security.txt 2026-12-16T14:03:42Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/security.txt'
[23] h-proxy_header-22  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad2200090-MAD
    a proxy header names its backend: x-served-by: cache-mad2200090-MAD
    observed: proxy_header = x-served-by: cache-mad2200090-MAD [https://n0hupsec.github.io/ 2026-12-16T14:03:42Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[24] h-version_disclosure-28  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: GitHub.com
    the response discloses a version: server: GitHub.com
    observed: version_disclosure = server: GitHub.com [https://n0hupsec.github.io/ 2026-12-16T14:03:42Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[25] h-security_header_absent-27  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options [https://n0hupsec.github.io/ 2026-12-16T14:03:42Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
