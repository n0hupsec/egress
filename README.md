# egress

**English** · [Español](https://translate.google.com/translate?sl=en&tl=es&u=https%3A%2F%2Fgithub.com%2Fn0hupsec%2Fegress%2Fblob%2Fmain%2FREADME.md)

**English** · [Español](https://translate.google.com/translate?sl=en&tl=es&u=https%3A%2F%2Fgithub.com%2Fn0hupsec%2Fegress%2Fblob%2Fmain%2FREADME.md)

DMZ egress mapper. Black box, passive first, explicit packet budget. Input: one URL.
Output: two ordered, falsifiable lists of crossing hypotheses towards the internal
network. It advises, it never exploits.

## Why

Around 200 security tools and none answering "I am in the DMZ, where do I get out?".
70 % of the value is recon and offline analyze; probing confirms, it does not discover.
That is why the packet is expensive and scarce.

## OPSEC arithmetic

Palo Alto alerts on 100 destinations in 2 s and is not configured by default; Fortinet
ships no DoS out of the box. The real risk is not counting ports, it is the WAF and
GuardDuty. Hence 10 packets, 3 per burst, 20 s between bursts and 8 negatives per 60 s
window.

## Trust model

V0 to V4, with V4 reserved for the auditor. MAIN requires a direct observation and no
undiscarded alternative; everything doubtful goes to CANDIDATES with `why_unverified`
and `promote_if`. `none` and `unknown` are not collapsed: executed with no result is not
the same as not executed.

## Usage

    egress https://dmz.example
python3 -m egress https://dmz.example   # without installing the script
    egress https://dmz.example --format json --brief
    egress https://dmz.example --confirm --profile onprem_ngfw
    python -m egress.doctor https://dmz.example

## Example report

[`examples/report.md`](examples/report.md) is a real run against the public lab fixture at
`https://n0hupsec.github.io/`, confirmed with a budget of 6. The fixture is a static site
with robots rules, a sitemap, internal hostnames, an endpoint and a candidate secret.

## Limits

Linux in v1. No authentication, no exploitation, no tunnel, no persistence. The honeypot
is only evaluated against the resolved DMZ host, never against subdomains.

## Status

537 tests. Tickets 01 to 21 closed. Lab validation per `LAB.md`.