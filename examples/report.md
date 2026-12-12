[!] low-confidence run

target: https://n0hupsec.github.io/
ip: 185.199.111.153
profile: onprem_ngfw
budget_used: 3
budget_total: 6
packets: 3
forensic: <5%
topology: A
branches: A
honeypot: unknown
timestamp: 2026-12-12T17:54:20Z
engagement: -

MAIN
[+] h-api_base-0  V1  interest=60
    api base may front an internal service: /api/v1/users
    observed: api_base = /api/v1/users [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the api_base seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm api_base from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/api/v1/users
[+] h-disallowed_path-1  V1  interest=65
    disallowed path may be unprotected: /admin
    observed: disallowed_path = /admin [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm disallowed_path from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/admin
[+] h-disallowed_path-2  V1  interest=65
    disallowed path may be unprotected: /backup
    observed: disallowed_path = /backup [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the disallowed_path seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm disallowed_path from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/backup

CANDIDATES
h-internal_hostname-4  unknown  interest=60
    why_unverified: no direct observation with every alternative ruled out
    internal hostname reachable from the DMZ: db01.corp.local
    observed: internal_hostname = db01.corp.local [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the dns_record seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm dns_record from the lab

    $ getent hosts db01.corp.local
h-js_endpoint-15  unknown  interest=45
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: https://n0hupsec.github.io/admin
    observed: js_endpoint = https://n0hupsec.github.io/admin [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/admin
h-internal_hostname-5  unknown  interest=60
    why_unverified: no direct observation with every alternative ruled out
    internal hostname reachable from the DMZ: jump.corp.local
    observed: internal_hostname = jump.corp.local [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the dns_record seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm dns_record from the lab

    $ getent hosts jump.corp.local
h-js_endpoint-10  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /api/v1/users
    observed: js_endpoint = /api/v1/users [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/api/v1/users
h-internal_hostname-6  unknown  interest=60
    why_unverified: no direct observation with every alternative ruled out
    internal hostname reachable from the DMZ: staging.corp.local
    observed: internal_hostname = staging.corp.local [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the dns_record seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm dns_record from the lab

    $ getent hosts staging.corp.local
h-js_endpoint-12  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /backup
    observed: js_endpoint = /backup [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/backup
h-js_endpoint-13  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: https://n0hupsec.github.io/
    observed: js_endpoint = https://n0hupsec.github.io/ [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/
h-js_endpoint-14  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: https://n0hupsec.github.io/about.html
    observed: js_endpoint = https://n0hupsec.github.io/about.html [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/about.html
h-js_endpoint-16  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: https://n0hupsec.github.io/sitemap.xml
    observed: js_endpoint = https://n0hupsec.github.io/sitemap.xml [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/sitemap.xml
h-js_endpoint-8  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /admin
    observed: js_endpoint = /admin [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/admin
h-js_endpoint-9  unknown  interest=35
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /admin/report
    observed: js_endpoint = /admin/report [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/admin/report
h-html_comment-3  unknown  interest=30
    why_unverified: no direct observation with every alternative ruled out
    comment mentions an internal path: /admin/report
    observed: html_comment = /admin/report [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the html_comment seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm html_comment from the lab

    $ curl -s https://n0hupsec.github.io/admin/report
h-secret_candidate-17  unknown  interest=25
    why_unverified: no direct observation with every alternative ruled out
    candidate secret may unlock a crossing: Kd9fQ2mLp7XzQ8vN4tRb
    observed: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the secret_candidate seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm secret_candidate from the lab

    $ grep -o Kd9fQ2mLp7XzQ8vN4tRb
h-js_endpoint-11  unknown  interest=20
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /app.js
    observed: js_endpoint = /app.js [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/app.js
h-js_endpoint-7  unknown  interest=20
    why_unverified: no direct observation with every alternative ruled out
    endpoint may reach the internal network: /about.html
    observed: js_endpoint = /about.html [https://n0hupsec.github.io/ 2026-12-12T17:54:17Z]
    inference: the js_endpoint seen at the edge may repeat behind the DMZ
    bridge: the DMZ service shares its deployment with the internal one
    downgrade: the command returns 404 from the lab
    upgrade: the command returns 200 with the same body as the edge
    open: confirm js_endpoint from the lab

    $ curl -s -o /dev/null -w '%{http_code}' https://n0hupsec.github.io/about.html
