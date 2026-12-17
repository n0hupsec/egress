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


# 1. app.load_transport accepts language and passes it to both transports.
p = ROOT / "egress" / "app.py"

replace_once(
    p,
    '''def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False):''',
    '''def load_transport(name, iface=None, proxy="", user_agent="", referer="", impersonate="",
                   ca_bundle="", insecure=False, language=""):''',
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
                )''',
    "app.load_transport.impersonate",
)

replace_once(
    p,
    '''        return transport.HttpTransport(
            iface=iface,
            proxy=proxy,
            user_agent=user_agent,
            referer=referer,
            ca_bundle=ca_bundle,
            insecure=insecure,
        )''',
    '''        return transport.HttpTransport(
            iface=iface,
            proxy=proxy,
            user_agent=user_agent,
            referer=referer,
            ca_bundle=ca_bundle,
            insecure=insecure,
            language=language,
        )''',
    "app.load_transport.stdlib",
)

# 2. cli: add --language and pass it through.
p = ROOT / "egress" / "cli.py"

replace_once(
    p,
    '''    parser.add_argument("--referer", default="", help="Referer to send with each request")''',
    '''    parser.add_argument("--referer", default="", help="Referer to send with each request")
    parser.add_argument(
        "--language", default="",
        help="Accept-Language to send; the profile decides by default",
    )''',
    "cli.language.arg",
)

replace_once(
    p,
    '''        transport = app.load_transport(
            args.transport,
            iface=machine.iface,
            proxy=args.proxy,
            user_agent=args.user_agent,
            referer=args.referer,
            impersonate=args.impersonate,
            ca_bundle=args.ca_bundle,
            insecure=args.insecure,
        )''',
    '''        transport = app.load_transport(
            args.transport,
            iface=machine.iface,
            proxy=args.proxy,
            user_agent=args.user_agent,
            referer=args.referer,
            impersonate=args.impersonate,
            ca_bundle=args.ca_bundle,
            insecure=args.insecure,
            language=args.language,
        )''',
    "cli.language.pass",
)

print("done")
