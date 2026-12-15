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
ip: 185.199.108.153
profile: onprem_ngfw
noise: normal
client: curl_cffi chrome | tls verified | iface ignored
budget_used: 16
budget_total: 30
packets: 26
forensic: <100%
requests_passive: 6
requests_directed: 16
hosts_contacted: 1
footprint: 6 passive, 16 directed, 1 host
topology: B
branches: B
honeypot: unknown
timestamp: 2026-12-15T17:32:38Z
engagement: -
commands: 'curl -s -o /dev/null -w %{http_code}' prints only the status code (200 exists, 401 exists behind auth, 404 missing, 000 no response and -sS says why: DNS, refused or timeout); 'curl -s' prints the body; 'curl -sI' prints the headers.

legend: ('[+] means defended in MAIN: a direct observation, no high honeypot and either a', ' preauth signal or an interest >= 70. It does not mean reachable; V1 is inference', ' or a single weak source.')

MAIN
| # | kind        | value                                   | grade | interest | why       | description |
| - | ----------- | --------------------------------------- | ----- | -------- | --------- | ----------- |
| 1 | js_endpoint | https://n0hupsec.github.io/             | V2    | 43       | confirmed | endpoint    |
| 2 | js_endpoint | https://n0hupsec.github.io/about.html   | V2    | 41       | confirmed | endpoint    |
| 3 | js_endpoint | https://n0hupsec.github.io/app.js       | V2    | 37       | confirmed | endpoint    |
| 4 | js_endpoint | https://n0hupsec.github.io/sitemap.xml  | V2    | 37       | confirmed | endpoint    |
| 5 | js_endpoint | https://n0hupsec.github.io/contact.html | V2    | 37       | confirmed | endpoint    |
| 6 | js_endpoint | https://n0hupsec.github.io/sitemap2.xml | V2    | 37       | confirmed | endpoint    |

[1] h-js_endpoint-19  V2  interest=43

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/'
[2] h-js_endpoint-20  V2  interest=41

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/about.html'
[3] h-js_endpoint-22  V2  interest=37

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/app.js'
[4] h-js_endpoint-24  V2  interest=37

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/sitemap.xml'
[5] h-js_endpoint-23  V2  interest=37

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/contact.html'
[6] h-js_endpoint-25  V2  interest=37

    $ curl.exe -s -o NUL -w '%{http_code}' 'https://n0hupsec.github.io/sitemap2.xml'

CANDIDATES
| #  | kind                   | value                                                        | grade   | interest | why           | description      |
| -- | ---------------------- | ------------------------------------------------------------ | ------- | -------- | ------------- | ---------------- |
| 1  | dns_record             | jump.corp.local                                              | unknown | 59       | never checked | dns              |
| 2  | dns_record             | db01.corp.local                                              | unknown | 52       | never checked | dns              |
| 3  | https_redirect_absent  | http://n0hupsec.github.io                                    | unknown | 41       | never checked | no https         |
| 4  | dns_record             | staging.corp.local                                           | unknown | 52       | never checked | dns              |
| 5  | version_disclosure     | server: GitHub.com                                           | unknown | 36       | never checked | version          |
| 6  | dns_record             | 10.0.0.5                                                     | unknown | 30       | never checked | dns              |
| 7  | ssrf_param             | next                                                         | unknown | 30       | never checked | url parameter    |
| 8  | dns_record             | corp.local                                                   | unknown | 30       | never checked | dns              |
| 9  | proxy_header           | x-served-by: cache-toj-leto2350077-TOJ                       | unknown | 27       | never checked | proxy header     |
| 10 | dns_record             | fd00::1                                                      | unknown | 30       | never checked | dns              |
| 11 | proxy_header           | x-served-by: cache-mad22062-MAD                              | unknown | 27       | never checked | proxy header     |
| 12 | dns_record             | fileserver01.corp.local                                      | unknown | 30       | never checked | dns              |
| 13 | proxy_header           | x-served-by: cache-toj-leto2350071-TOJ                       | unknown | 27       | never checked | proxy header     |
| 14 | proxy_header           | x-served-by: cache-toj-leto2350060-TOJ                       | unknown | 27       | never checked | proxy header     |
| 15 | secret_candidate       | Kd9fQ2mLp7XzQ8vN4tRb                                         | unknown | 25       | never checked | candidate secret |
| 16 | secret_candidate       | sk_live_4Qm2Xr9Tb1Vn                                         | unknown | 25       | never checked | candidate secret |
| 17 | proxy_header           | x-served-by: cache-mad2200107-MAD                            | unknown | 25       | never checked | proxy header     |
| 18 | security_header_absent | content-security-policy, permissions-policy, referrer-policy | unknown | 20       | never checked | missing headers  |

[7] h-internal_hostname-5  unknown  interest=59
    why_unverified: heuristic only, never checked from the lab: internal_hostname = jump.corp.local

    $ Resolve-DnsName -Name 'jump.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'jump.corp.local'
[8] h-internal_hostname-2  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = db01.corp.local

    $ Resolve-DnsName -Name 'db01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'db01.corp.local'
[9] h-https_redirect_absent-34  unknown  interest=41
    why_unverified: heuristic only, never checked from the lab: https_redirect_absent = http://n0hupsec.github.io

    $ curl.exe -sI 'http://n0hupsec.github.io'
[10] h-internal_hostname-6  unknown  interest=52
    why_unverified: heuristic only, never checked from the lab: internal_hostname = staging.corp.local

    $ Resolve-DnsName -Name 'staging.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'staging.corp.local'
[11] h-version_disclosure-32  unknown  interest=36
    why_unverified: heuristic only, never checked from the lab: version_disclosure = server: GitHub.com

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[12] h-internal_hostname-0  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = 10.0.0.5

    $ Resolve-DnsName -Name '10.0.0.5' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'10.0.0.5'
[13] h-ssrf_param-35  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: ssrf_param = next

    $ curl.exe -s 'https://n0hupsec.github.io/?next=https://egress.invalid/x'
[14] h-internal_hostname-1  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = corp.local

    $ Resolve-DnsName -Name 'corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'corp.local'
[15] h-proxy_header-30  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350077-TOJ

    $ curl.exe -sI 'https://n0hupsec.github.io/humans.txt'
[16] h-internal_hostname-3  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fd00::1

    $ Resolve-DnsName -Name 'fd00::1' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fd00::1'
[17] h-proxy_header-27  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad22062-MAD

    $ curl.exe -sI 'https://n0hupsec.github.io/robots.txt'
[18] h-internal_hostname-4  unknown  interest=30
    why_unverified: heuristic only, never checked from the lab: internal_hostname = fileserver01.corp.local

    $ Resolve-DnsName -Name 'fileserver01.corp.local' -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w "%{http_code}" http://'fileserver01.corp.local'
[19] h-proxy_header-28  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350071-TOJ

    $ curl.exe -sI 'https://n0hupsec.github.io/sitemap.xml'
[20] h-proxy_header-29  unknown  interest=27
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-toj-leto2350060-TOJ

    $ curl.exe -sI 'https://n0hupsec.github.io/security.txt'
[21] h-secret_candidate-13  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: secret_candidate = Kd9fQ2mLp7XzQ8vN4tRb

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'Kd9fQ2mLp7XzQ8vN4tRb'
[22] h-secret_candidate-14  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: secret_candidate = sk_live_4Qm2Xr9Tb1Vn

    $ Get-ChildItem -Recurse -File | Select-String -SimpleMatch 'sk_live_4Qm2Xr9Tb1Vn'
[23] h-proxy_header-26  unknown  interest=25
    why_unverified: heuristic only, never checked from the lab: proxy_header = x-served-by: cache-mad2200107-MAD

    $ curl.exe -sI 'https://n0hupsec.github.io/'
[24] h-security_header_absent-31  unknown  interest=20
    why_unverified: heuristic only, never checked from the lab: security_header_absent = content-security-policy, permissions-policy, referrer-policy, x-content-type-options, x-frame-options

    $ curl.exe -sI 'https://n0hupsec.github.io/'
