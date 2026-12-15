[!] low-confidence run: 6 of 24 in MAIN (25% < 30%)
[!] degraded: scope: n0hupsec.github.io
[!] degraded: h-https_redirect_absent-34: the check did not hold
[!] degraded: h-api_base-7: status 404
[!] degraded: h-disallowed_path-8: status 404
[!] degraded: h-disallowed_path-9: status 404
[!] degraded: h-html_comment-10: status 404
[!] degraded: h-js_endpoint-18: status 404
[!] degraded: /.git/HEAD: status 404
[!] degraded: /.env: status 404
[!] degraded: /backup.zip: status 404

target: http://n0hupsec.github.io
ip: 185.199.111.153
profile: onprem_ngfw
noise: normal
budget_used: 16
budget_total: 30
packets: 25
forensic: <100%
requests_passive: 6
requests_directed: 16
hosts_contacted: 1
footprint: 6 passive, 16 directed, 1 host
topology: B
branches: B
honeypot: unknown
timestamp: 2026-12-15T14:02:13Z
engagement: -
legend: ('[+] means defended in MAIN: a direct observation, no high honeypot and either a', ' preauth signal or an interest >= 70. It does not mean reachable; V1 is inference', ' or a single weak source.')

MAIN
h-js_endpoint-19  V2  interest=43
    endpoint may reach the internal network: https://n0hupsec.github.io/
    observed: js_endpoint = https://n0hupsec.github.io/ [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/'
h-js_endpoint-20  V2  interest=41
    endpoint may reach the internal network: https://n0hupsec.github.io/about.html
    observed: js_endpoint = https://n0hupsec.github.io/about.html [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/about.html'
h-js_endpoint-22  V2  interest=37
    endpoint may reach the internal network: https://n0hupsec.github.io/app.js
    observed: js_endpoint = https://n0hupsec.github.io/app.js [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/app.js'
h-js_endpoint-24  V2  interest=37
    endpoint may reach the internal network: https://n0hupsec.github.io/sitemap.xml
    observed: js_endpoint = https://n0hupsec.github.io/sitemap.xml [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/sitemap.xml'
h-js_endpoint-23  V2  interest=37
    endpoint may reach the internal network: https://n0hupsec.github.io/contact.html
    observed: js_endpoint = https://n0hupsec.github.io/contact.html [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/contact.html'
h-js_endpoint-25  V2  interest=37
    endpoint may reach the internal network: https://n0hupsec.github.io/sitemap2.xml
    observed: js_endpoint = https://n0hupsec.github.io/sitemap2.xml [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the path answers 404 from the lab
    upgrade: the path answers 200 from the lab
    open: confirm js_endpoint from the lab

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/sitemap2.xml'

CANDIDATES
h-internal_hostname-5  unknown  interest=59
    why_unverified: heuristic only, never checked from the lab: internal_hostname = jump.corp.local
    internal hostname reachable from the DMZ: jump.corp.local
    observed: internal_hostname = jump.corp.local [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'jump.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'jump.corp.local'
h-internal_hostname-2  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = db01.corp.local
    internal hostname reachable from the DMZ: db01.corp.local
    observed: internal_hostname = db01.corp.local [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'db01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'db01.corp.local'
h-https_redirect_absent-34  unknown  interest=41
    why_unverified: heuristic only, never checked from the lab: https_redirect_absent = http://n0hupsec.github.io
    the edge does not force https: http://n0hupsec.github.io
    observed: https_redirect_absent = http://n0hupsec.github.io [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the https_redirect_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the http URL now redirects to https
    upgrade: the http URL still answers without a redirect
    open: confirm https_redirect_absent from the lab

    $ curl.exe -sI 'http://n0hupsec.github.io'
h-internal_hostname-6  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = staging.corp.local
    internal hostname reachable from the DMZ: staging.corp.local
    observed: internal_hostname = staging.corp.local [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'staging.corp.local'
h-version_disclosure-32  unknown  interest=36
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: GitHub.com
    the response discloses a version: server: GitHub.com
    observed: version_disclosure = server: GitHub.com [https://n0hupsec.github.io/ 2026-12-15T14:02:03Z]
    inference: the version_disclosure seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the banner is stripped on a second fetch
    upgrade: the banner repeats on a second fetch
    open: confirm version_disclosure from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = 10.0.0.5
    internal hostname reachable from the DMZ: 10.0.0.5
    observed: internal_hostname = 10.0.0.5 [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name '10.0.0.5' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'10.0.0.5'
h-ssrf_param-35  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next
    a parameter takes a URL: next
    observed: ssrf_param = next [https://n0hupsec.github.io/?next=https://egress.invalid/x 2026-12-15T14:02:03Z]
    inference: the ssrf_param seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the parameter no longer reflects the URL
    upgrade: the server still fetches the URL we hand it
    open: confirm ssrf_param from the lab

    $ curl.exe -s 'https://n0hupsec.github.io/?next=https://egress.invalid/x'
h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = corp.local
    internal hostname reachable from the DMZ: corp.local
    observed: internal_hostname = corp.local [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'corp.local'
h-proxy_header-30  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350076-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350076-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350076-TOJ [https://n0hupsec.github.io/humans.txt 2026-12-15T14:02:03Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/humans.txt'
h-internal_hostname-3  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fd00::1
    internal hostname reachable from the DMZ: fd00::1
    observed: internal_hostname = fd00::1 [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fd00::1' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fd00::1'
h-proxy_header-27  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350061-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350061-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350061-TOJ [https://n0hupsec.github.io/robots.txt 2026-12-15T14:02:03Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/robots.txt'
h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fileserver01.corp.local
    internal hostname reachable from the DMZ: fileserver01.corp.local
    observed: internal_hostname = fileserver01.corp.local [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the internal_hostname seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the name does not resolve from the lab
    upgrade: the name resolves to a private address from the lab
    open: confirm internal_hostname from the lab

    $ Resolve-DnsName -Name 'fileserver01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fileserver01.corp.local'
h-proxy_header-28  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350030-TOJ
    a proxy header names its backend: x-served-by: cache-toj-leto2350030-TOJ
    observed: proxy_header = x-served-by: cache-toj-leto2350030-TOJ [https://n0hupsec.github.io/sitemap.xml 2026-12-15T14:02:03Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/sitemap.xml'
h-proxy_header-29  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad22049-MAD
    a proxy header names its backend: x-served-by: cache-mad22049-MAD
    observed: proxy_header = x-served-by: cache-mad22049-MAD [https://n0hupsec.github.io/security.txt 2026-12-15T14:02:03Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/security.txt'
h-secret_candidate-13  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb
    candidate secret may unlock a crossing: Kd9fQ2mLp7XzQ8vN4tRb
    observed: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'Kd9fQ2mLp7XzQ8vN4tRb'
h-secret_candidate-14  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: secret_candidate = sk_live_4Qm2Xr9Tb1Vn
    candidate secret may unlock a crossing: sk_live_4Qm2Xr9Tb1Vn
    observed: secret_candidate = sk_live_4Qm2Xr9Tb1Vn [http://n0hupsec.github.io 2026-12-15T14:02:03Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the value does not appear in the served tree
    upgrade: the value appears in the served tree
    open: confirm secret_candidate from the lab

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'sk_live_4Qm2Xr9Tb1Vn'
h-proxy_header-26  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad22048-MAD
    a proxy header names its backend: x-served-by: cache-mad22048-MAD
    observed: proxy_header = x-served-by: cache-mad22048-MAD [https://n0hupsec.github.io/ 2026-12-15T14:02:03Z]
    inference: the proxy_header seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header is absent on a second fetch
    upgrade: the header repeats on a second fetch
    open: confirm proxy_header from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
h-security_header_absent-31  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    a security header is missing: content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options
    observed: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options [https://n0hupsec.github.io/ 2026-12-15T14:02:03Z]
    inference: the security_header_absent seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the header appears on a second fetch
    upgrade: the header stays absent on a second fetch
    open: confirm security_header_absent from the lab

    $ curl.exe -sI 'https://n0hupsec.github.io/'
