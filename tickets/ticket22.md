# Ticket 22 - real HTTP transport

SPEC: §7, §25
Tier: P1
Depends on: 10

## Allowed paths
egress/collect/transport.py, egress/app.py, egress/cli.py, verify.ps1, .gitignore,
tests/test_http_transport.py

## Contract
1. `HttpTransport` implements the transport on stdlib: no new dependencies.
2. It follows redirects and returns the final URL, the status, the headers and the body.
3. An HTTP error is still a response, not an exception: the body and the status survive.
4. The timeout is configurable and the body is capped.
5. The opener is injectable so tests never open a socket.
6. The CLI defaults to `--transport real`, and the gate uses `fake` where there is no
   network.

## Acceptance
1. A normal response returns status, headers and body.
2. The final URL is the redirect target, not the requested one.
3. A 404 arrives as a response carrying its status.
4. The timeout is passed to the opener.
5. The body is cut at the cap.
6. The CLI resolves `real` and `fake` to different transports.
