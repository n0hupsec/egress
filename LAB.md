# Lab validation

The tool advises; the lab decides. This checklist is walked end to end before a run is
accepted.

## Preparation

- Isolated DMZ, a single entry URL, no access from the auditor into the internal network.
- egress installed with `pip install -e .`. `python -m egress.doctor` must show `root`,
  `iface` and `route` green; `gau` and `waybackurls` come out DEGRADED on a clean box and
  that is expected: they only add recon sources.
- opsec profile chosen and written down; budget recorded (`--budget` is the hard cap).
- Auditor clock synchronised: timestamps are compared afterwards.

## Capture

- md and json output of the same run stored unedited.
- Copy of the HTML/JS cache the ANALYZE stage ran on.
- Dump of `id`, routes, interfaces and resolv.conf from the DMZ host.
- Start and end timestamps, and the exact command used.

## Criteria

- Every MAIN element is tested by hand from another environment and with its command.
- MAIN without a direct observation invalidates the run.
- Assigned veracity equal to or lower than the one observed on reproduction.
- Confidence warnings reviewed: thin main and low confidence are not ignored.
- An edge verdict must carry the origin as a hypothesis, never as a fact.

## What invalidates the run

- Changes in the DMZ during the capture window.
- Probing without a declared budget or above the hard cap.
- MAIN with heuristic-only evidence.
- Out-of-scope redirects probed.

## Record

- Date, profile, consumed budget, emitted packets and estimated forensic trail.
- Differences between expected and observed, with their reason.
- Auditor signature and exact tool version.