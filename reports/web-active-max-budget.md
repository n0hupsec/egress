[!] low-confidence run: 3 of 26 in MAIN (11% < 30%)

target: https://n0hupsec.github.io/
ip: 185.199.110.153
profile: onprem_ngfw
noise: normal
client: curl_cffi chrome154 | tls verified | cert SANs unavailable: TLS probe disabled (use --tls-probe)
packets: 20
budget: 30
spent: 15
forensic: <50%
blocked: -
requests_passive: 6
requests_directed: 14
hosts_contacted: 1
footprint: 6 passive, 14 directed, 1 host
version: 50669ff
schema: egress-report/3.14
exposure: edge
honeypot: unknown
timestamp: 2026-12-18T14:13:08Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: [+] means defended in MAIN: a direct observation, no high honeypot and either a preauth signal or an interest >= 70. It does not mean reachable; V1 is inference or a single weak source.

MAIN
| # | kind        | value                                 | grade | interest | why       | description              |
| - | ----------- | ------------------------------------- | ----- | -------- | --------- | ------------------------ |
| 1 | api_base    | /api/v2/search.json                   | V2    | 71       | confirmed | api base                 |
| 2 | js_endpoint | https://n0hupsec.github.io/app.js     | V2    | 37       | confirmed | endpoint                 |
| 3 | js_endpoint | https://n0hupsec.github.io/about.html | V2    | 33       | confirmed | declared in security.txt |

[1] [+] h-api_base-9  V2  interest=71
    api base may front an internal service: /api/v2/search.json
    observed: api_base = /api/v2/search.json [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm api_base from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/api/v2/search.json'
[2] h-js_endpoint-24  V2  interest=37
    endpoint may reach the internal network: https://n0hupsec.github.io/app.js
    observed: js_endpoint = https://n0hupsec.github.io/app.js [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/app.js'
[3] h-js_endpoint-19  V2  interest=33
    endpoint may reach the internal network: https://n0hupsec.github.io/about.html
    declared: https://n0hupsec.github.io/security.txt
    observed: js_endpoint = https://n0hupsec.github.io/about.html [https://n0hupsec.github.io/security.txt 2026-12-18T14:12:47Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/about.html'

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description      |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | ---------------- |
| 1  | dns_record             | proxy.corp.local                                             | unknown | 60       | never checked | dns              |
| 2  | dns_record             | jump.corp.local                                              | unknown | 59       | never checked | dns              |
| 3  | html_comment           | /backup/2026-12.sql                                          | unknown | 35       | never checked | comment          |
| 4  | dns_record             | api.staging.corp.local                                       | unknown | 55       | never checked | dns              |
| 5  | secret_candidate       | Kd9fQ2mLp7XzQ8vN4tRb                                         | unknown | 30       | never checked | candidate secret |
| 6  | dns_record             | db01.corp.local                                              | unknown | 52       | never checked | dns              |
| 7  | secret_candidate       | sk_live_4Qm2Xr9Tb1Vn                                         | unknown | 30       | never checked | candidate secret |
| 8  | dns_record             | staging.corp.local                                           | unknown | 52       | never checked | dns              |
| 9  | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter    |
| 10 | dns_record             | search.corp.local                                            | unknown | 37       | never checked | dns              |
| 11 | proxy_header           | x-served-by: cache-toj-leto2350068-TOJ                       | unknown | 27       | never checked | proxy header     |
| 12 | dns_record             | 10.0.0.5                                                     | unknown | 30       | never checked | dns              |
| 13 | proxy_header           | x-served-by: cache-mad2200123-MAD                            | unknown | 27       | never checked | proxy header     |
| 14 | dns_record             | corp.local                                                   | unknown | 30       | never checked | dns              |
| 15 | proxy_header           | x-served-by: cache-toj-leto2350034-TOJ                       | unknown | 27       | never checked | proxy header     |
| 16 | dns_record             | fd00::1                                                      | unknown | 30       | never checked | dns              |
| 17 | proxy_header           | x-served-by: cache-mad22032-MAD                              | unknown | 27       | never checked | proxy header     |
| 18 | dns_record             | fileserver01.corp.local                                      | unknown | 30       | never checked | dns              |
| 19 | proxy_header           | x-served-by: cache-toj-leto2350033-TOJ                       | unknown | 25       | never checked | proxy header     |
| 20 | version_disclosure     | server: GitHub.com                                           | unknown | 25       | never checked | version          |
| 21 | js_endpoint            | https://api.staging.corp.local/health                        | unknown | 22       | never checked | endpoint         |
| 22 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers  |
| 23 | js_endpoint            | https://search.corp.local:9200                               | unknown | 0        | never checked | endpoint         |

[4] h-internal_hostname-1-2  unknown  interest=60
    why_unverified: heuristic only, never checked from the lab: internal_hostname = proxy.corp.local
    internal hostname reachable from the DMZ: proxy.corp.local
    observed: internal_hostname = proxy.corp.local [https://n0hupsec.github.io/about.html 2026-12-18T14:13:08Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'proxy.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'proxy.corp.local'
[5] h-internal_hostname-6  unknown  interest=59
    why_unverified: heuristic only, never checked from the lab: internal_hostname = jump.corp.local
    internal hostname reachable from the DMZ: jump.corp.local
    observed: internal_hostname = jump.corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'jump.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'jump.corp.local'
[6] h-html_comment-2  unknown  interest=35
    why_unverified: heuristic only, never checked from the lab: html_comment = /backup/2026-12.sql
    comment mentions an internal path: /backup/2026-12.sql
    observed: html_comment = /backup/2026-12.sql [https://n0hupsec.github.io/about.html 2026-12-18T14:13:08Z]
    inference: the html_comment seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the body lacks the comment
    upgrade: the body carries the same comment
    open: confirm html_comment from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/backup/2026-12.sql'
[7] h-internal_hostname-1  unknown  interest=55
    why_unverified: heuristic only, never checked from the lab: internal_hostname = api.staging.corp.local
    internal hostname reachable from the DMZ: api.staging.corp.local
    observed: internal_hostname = api.staging.corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'api.staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'api.staging.corp.local'
[8] h-secret_candidate-16  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb
    candidate secret may unlock a crossing: Kd9fQ2mLp7XzQ8vN4tRb
    observed: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'Kd9fQ2mLp7XzQ8vN4tRb'
[9] h-internal_hostname-3  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = db01.corp.local
    internal hostname reachable from the DMZ: db01.corp.local
    observed: internal_hostname = db01.corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'db01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'db01.corp.local'
[10] h-secret_candidate-17  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: secret_candidate = sk_live_4Qm2Xr9Tb1Vn
    candidate secret may unlock a crossing: sk_live_4Qm2Xr9Tb1Vn
    observed: secret_candidate = sk_live_4Qm2Xr9Tb1Vn [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'sk_live_4Qm2Xr9Tb1Vn'
[11] h-internal_hostname-7  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = staging.corp.local
    internal hostname reachable from the DMZ: staging.corp.local
    observed: internal_hostname = staging.corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'staging.corp.local'
[12] h-ssrf_param-35  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [https://n0hupsec.github.io/?next=https://egress.invalid/x 2026-12-18T14:12:47Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/?next=https://egress.invalid/x'
[13] h-internal_hostname-0-2  unknown  interest=37
    why_unverified: heuristic only, never checked from the lab: internal_hostname = search.corp.local
    internal hostname reachable from the DMZ: search.corp.local
    observed: internal_hostname = search.corp.local [https://n0hupsec.github.io/api/v2/search.json 2026-12-18T14:13:08Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'search.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'search.corp.local'
[14] h-proxy_header-28  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350068-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350068-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350068-TOJ [https://n0hupsec.github.io/app.js 2026-12-18T14:12:47Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/app.js'
[15] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = 10.0.0.5
    internal hostname reachable from the DMZ: 10.0.0.5
    observed: internal_hostname = 10.0.0.5 [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name '10.0.0.5' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'10.0.0.5'
[16] h-proxy_header-29  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad2200123-MAD
    a proxy header names its backend: x-served-by: cache-mad2200123-MAD
    observed: proxy_header = x-served-by: cache-mad2200123-MAD [https://n0hupsec.github.io/robots.txt 2026-12-18T14:12:47Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/robots.txt'
[17] h-internal_hostname-2  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = corp.local
    internal hostname reachable from the DMZ: corp.local
    observed: internal_hostname = corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'corp.local'
[18] h-proxy_header-30  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350034-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350034-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350034-TOJ [https://n0hupsec.github.io/sitemap.xml 2026-12-18T14:12:47Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/sitemap.xml'
[19] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fd00::1
    internal hostname reachable from the DMZ: fd00::1
    observed: internal_hostname = fd00::1 [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fd00::1' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fd00::1'
[20] h-proxy_header-31  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad22032-MAD
    a proxy header names its backend: x-served-by: cache-mad22032-MAD
    observed: proxy_header = x-served-by: cache-mad22032-MAD [https://n0hupsec.github.io/security.txt 2026-12-18T14:12:47Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/security.txt'
[21] h-internal_hostname-5  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fileserver01.corp.local
    internal hostname reachable from the DMZ: fileserver01.corp.local
    observed: internal_hostname = fileserver01.corp.local [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fileserver01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fileserver01.corp.local'
[22] h-proxy_header-27  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350033-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350033-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350033-TOJ [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[23] h-version_disclosure-33  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: GitHub.com
    the response discloses a version: server: GitHub.com
    observed: version_disclosure = server: GitHub.com [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[24] h-js_endpoint-18  unknown  interest=22
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://api.staging.corp.local/health
    endpoint may reach the internal network: https://api.staging.corp.local/health
    observed: js_endpoint = https://api.staging.corp.local/health [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://api.staging.corp.local/health'
[25] h-security_header_absent-32  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options [https://n0hupsec.github.io/ 2026-12-18T14:12:47Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[26] h-js_endpoint-2  unknown  interest=0
    why_unverified: heuristic only, never checked from the lab: js_endpoint = https://search.corp.local:9200
    endpoint may reach the internal network: https://search.corp.local:9200
    observed: js_endpoint = https://search.corp.local:9200 [https://n0hupsec.github.io/api/v2/search.json 2026-12-18T14:13:08Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://search.corp.local:9200'

DEGRADED (10)
  [!] cert SANs unavailable: TLS probe disabled (use --tls-probe)
  [!] h-ssrf_param-35: the check did not hold
  [!] h-api_base-8: status 404
  [!] h-api_base-10: status 404
  [!] h-disallowed_path-11: status 404
  [!] h-disallowed_path-12: status 404
  [!] h-html_comment-13: status 404
  [!] h-js_endpoint-18: TransportError
  [!] h-js_endpoint-26: status 404
  [!] discovered: 4 hypotheses from confirmed bodies
