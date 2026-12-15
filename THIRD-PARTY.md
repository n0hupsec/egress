| component | license | use | degraded without it |
|---|---|---|---|
| gau | MIT | recon_ext | lost; Wayback remains |
| waybackurls | MIT | recon_ext | lost; CDX remains |
| curl_cffi | MIT | default client: the TLS handshake and HTTP/2 of a browser | falls back to the stdlib client, which leaves Python's TLS fingerprint |
| cffi | MIT | curl_cffi's bridge to libcurl | curl_cffi unavailable |
| pycparser | BSD-3-Clause | cffi's C parser | curl_cffi unavailable |
| certifi | MPL-2.0 | CA bundle used by the default client | verification falls back to the system store |
| cryptography | Apache-2.0 OR BSD-3-Clause | reads the peer certificate for its SANs | the report loses the certificate evidence |
