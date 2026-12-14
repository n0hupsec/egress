# Ticket 07c - doctor, binaries, interface and degradation

SPEC: §5.x, §25
Tier: P2
Depends on: 07a

## Allowed paths
egress/doctor.py, tests/test_doctor.py

## Contract
1. `python -m egress.doctor` checks root, a usable interface, the default route, the
   presence and version of gau and waybackurls, the permissions of the artifacts
   directory and DNS resolution.
2. Exits 0 when everything is there, 1 when something that degrades is missing, 2 when
   something essential is missing.
3. Prints the degradation matrix: what is lost without each binary, without root and
   without iface.
4. No network beyond the DNS resolution of the target itself.
5. One line per check, no colour off a TTY.
6. A check reports; it does not create the artifacts directory.

## Acceptance
1. Everything present: exit 0 and the full matrix.
2. Without root: exit 2 and the root line marked.
3. Without gau: exit 1 and "recon_ext degraded to DNS and Wayback".
4. A missing artifacts directory is reported as missing and left untouched.
5. Every line of the matrix has its test.
