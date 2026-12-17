import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(r"C:\Users\mario\Videos\clips\Proyecto")


def replace_once(path, old, new, label):
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"skip {label}: already patched")
        return
    if old not in text:
        print(f"FAIL {label}: anchor not found")
        sys.exit(1)
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="")
    print(f"ok {label}")


# 1. impersonate.py: tls_probe off by default, note when disabled.
p = ROOT / "egress" / "collect" / "impersonate.py"

replace_once(
    p,
    '''    def __init__(self, profile="", timeout=10.0, user_agent="", referer="",
                 proxy="", iface="", language="", tls_probe=True, ca_bundle="",
                 insecure=False):''',
    '''    def __init__(self, profile="", timeout=10.0, user_agent="", referer="",
                 proxy="", iface="", language="", tls_probe=False, ca_bundle="",
                 insecure=False):''',
    "impersonate.__init__.tls_probe",
)

replace_once(
    p,
    '''        note = "" if _x509 is not None else "sans unavailable: pip install cryptography"
        if identity.major_of(self.user_agent) not in ("", self.major):''',
    '''        note = "" if _x509 is not None else "sans unavailable: pip install cryptography"
        if not self.tls_probe and self.chromium:
            note = "; ".join(
                part
                for part in (
                    note,
                    "cert SANs unavailable: TLS probe disabled (use --tls-probe)",
                )
                if part
            )
        if identity.major_of(self.user_agent) not in ("", self.major):''',
    "impersonate.tls_note",
)

# 2. app.py: load_transport accepts tls_probe, degraded names the disabled probe.
p = ROOT / "egress" / "app.py"

replace_once(
    p,
    '''def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False, language=""):''',
    '''def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False, language="", tls_probe=False):''',
    "app.load_transport.signature",
)

replace_once(
    p,
    '''                return ImpersonatedTransport(
                    profile=impersonate or DEFAULT_PROFILE,
                    user_agent=user_agent,
                    referer=referer,
                    proxy=proxy,
                    iface=iface,
                    ca_bundle=ca_bundle,
                    insecure=insecure,
                    language=language,
                )''',
    '''                return ImpersonatedTransport(
                    profile=impersonate or DEFAULT_PROFILE,
                    user_agent=user_agent,
                    referer=referer,
                    proxy=proxy,
                    iface=iface,
                    ca_bundle=ca_bundle,
                    insecure=insecure,
                    language=language,
                    tls_probe=tls_probe,
                )''',
    "app.load_transport.impersonate",
)

replace_once(
    p,
    '''        degraded.extend(getattr(stages, "degraded", ()))
        machine.requests_passive = int(getattr(stages.recon, "requests", 0) or 0) + int(''',
    '''        degraded.extend(getattr(stages, "degraded", ()))
        if getattr(transport, "tls_probe", None) is False and getattr(transport, "chromium", False):
            degraded.append("cert SANs unavailable: TLS probe disabled (use --tls-probe)")
        machine.requests_passive = int(getattr(stages.recon, "requests", 0) or 0) + int(''',
    "app.run.degraded.tls_probe",
)

# 3. cli.py: --tls-probe flag and pass through.
p = ROOT / "egress" / "cli.py"

replace_once(
    p,
    '''    parser.add_argument(
        "--language", default="",
        help="Accept-Language to send; the profile decides by default",
    )''',
    '''    parser.add_argument(
        "--language", default="",
        help="Accept-Language to send; the profile decides by default",
    )
    parser.add_argument(
        "--tls-probe", action="store_true",
        help="read the peer certificate with a second handshake; off by default",
    )''',
    "cli.tls_probe.arg",
)

replace_once(
    p,
    '''            ca_bundle=args.ca_bundle,
            insecure=args.insecure,
            language=args.language,
        )''',
    '''            ca_bundle=args.ca_bundle,
            insecure=args.insecure,
            language=args.language,
            tls_probe=args.tls_probe,
        )''',
    "cli.tls_probe.pass",
)

# 4. SPEC.md §7, §10, §28 and the hash.
spec = ROOT / "SPEC.md"
text = spec.read_text(encoding="utf-8-sig")

old7 = "favicon hash, 404 page, TLS chain, headers."
new7 = "favicon hash, 404 page, TLS chain (only with --tls-probe on the impersonated client; the stdlib client reads it from the established socket), headers."
if new7 in text:
    print("skip spec §7: already patched")
elif old7 in text:
    text = text.replace(old7, new7, 1)
    print("ok spec §7")
else:
    print("FAIL spec §7: anchor not found")
    sys.exit(1)

old10 = "Scores origin signals (A directly to a datacenter, certificate SAN on the IP, same app by"
new10 = "Scores origin signals (A directly to a datacenter, certificate SAN on the IP (requires --tls-probe on the impersonated client; the stdlib client reads it from the established socket), same app by"
if new10 in text:
    print("skip spec §10: already patched")
elif old10 in text:
    text = text.replace(old10, new10, 1)
    print("ok spec §10")
else:
    print("FAIL spec §10: anchor not found")
    sys.exit(1)

old28 = "An explicit --user-agent or --language replaces the profile's value and the header notes the gap."
new28 = "An explicit --user-agent or --language replaces the profile's value and the header notes the gap. The TLS probe is opt-in: the impersonated client does not open a second handshake by default, because a second JA3 from the same IP is a tell. --tls-probe enables it; the stdlib client reads the certificate from the established socket without a second handshake."
if new28 in text:
    print("skip spec §28: already patched")
elif old28 in text:
    text = text.replace(old28, new28, 1)
    print("ok spec §28")
else:
    print("FAIL spec §28: anchor not found")
    sys.exit(1)

normalized = text.replace("\r", "").replace("\ufeff", "")
normalized = re.sub(r"(?m)^hash:.*$", "hash:", normalized)
digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

text = re.sub(r"(?m)^hash:.*$", f"hash: {digest}", text, count=1)
spec.write_text(text, encoding="utf-8", newline="")
(ROOT / "SPEC.sha256").write_text(digest + "\n", encoding="utf-8", newline="")
print("ok spec hash", digest)

check = spec.read_text(encoding="utf-8-sig")
check = check.replace("\r", "").replace("\ufeff", "")
check = re.sub(r"(?m)^hash:.*$", "hash:", check)
got = hashlib.sha256(check.encode("utf-8")).hexdigest()
want = (ROOT / "SPEC.sha256").read_text(encoding="utf-8").strip().split()[0]
if got != want:
    print("FAIL hash verification", got, want)
    sys.exit(1)
print("ok hash verification")

print("done")
