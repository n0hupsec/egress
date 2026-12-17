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


# 1. pace: equal bounds sleep exactly.
p = ROOT / "egress" / "collect" / "pace.py"

replace_once(
    p,
    '''    if high > low:
        sleep(random.uniform(low, high))''',
    '''    if high >= low and high > 0:
        sleep(random.uniform(low, high))''',
    "pace.equal_bounds",
)

# 2. transport: parse Retry-After and wait.
p = ROOT / "egress" / "collect" / "transport.py"

replace_once(
    p,
    "from egress.collect import identity",
    "from egress.collect import identity\nfrom egress.collect import pace",
    "transport.import.pace",
)

replace_once(
    p,
    '''def _decode(raw, encoding):
    if "gzip" in (encoding or "").lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_DECOMPRESSED)
        except zlib.error:
            pass
    return raw[:MAX_DECOMPRESSED].decode("utf-8", "replace")''',
    '''def _decode(raw, encoding):
    if "gzip" in (encoding or "").lower():
        try:
            raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_DECOMPRESSED)
        except zlib.error:
            pass
    return raw[:MAX_DECOMPRESSED].decode("utf-8", "replace")


def _retry_after(headers):
    """Seconds the server asked us to wait, capped at 30; 0 when absent or not numeric."""
    value = None
    if hasattr(headers, "get"):
        value = headers.get("Retry-After")
        if value is None:
            value = headers.get("retry-after")
    if value is None:
        return 0
    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        return 0
    if seconds <= 0:
        return 0
    return min(seconds, 30.0)


def _maybe_wait(response):
    """Honour a numeric Retry-After on 429 or 503, capped at 30 seconds."""
    if response.status not in (429, 503):
        return
    seconds = _retry_after(response.headers)
    if seconds:
        pace.wait((seconds, seconds))''',
    "transport.retry_after",
)

replace_once(
    p,
    '''                return Response(
                    response.geturl(),
                    response.status,
                    Headers(response.headers.items()),
                    _decode(raw, response.headers.get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(response),
                )''',
    '''                result = Response(
                    response.geturl(),
                    response.status,
                    Headers(response.headers.items()),
                    _decode(raw, response.headers.get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(response),
                )
                _maybe_wait(result)
                return result''',
    "transport.call.success",
)

replace_once(
    p,
    '''                return Response(
                    exc.geturl() or url,
                    exc.code,
                    Headers((exc.headers or {}).items()),
                    _decode(raw, (exc.headers or {}).get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(exc),
                )''',
    '''                result = Response(
                    exc.geturl() or url,
                    exc.code,
                    Headers((exc.headers or {}).items()),
                    _decode(raw, (exc.headers or {}).get("Content-Encoding")),
                    truncated,
                    raw,
                    _peer_sans(exc),
                )
                _maybe_wait(result)
                return result''',
    "transport.call.httperror",
)

# 3. impersonate: same wait.
p = ROOT / "egress" / "collect" / "impersonate.py"

replace_once(
    p,
    "from egress.collect.transport import MAX_BODY, Headers, Response, TransportError",
    "from egress.collect.transport import MAX_BODY, Headers, Response, TransportError, _maybe_wait",
    "impersonate.import",
)

replace_once(
    p,
    '''        final = str(response.url)
        return Response(
            final,
            int(response.status_code),
            Headers(response.headers.items()),
            raw.decode("utf-8", "replace"),
            truncated,
            raw,
            self._tls(final or url),
        )''',
    '''        final = str(response.url)
        result = Response(
            final,
            int(response.status_code),
            Headers(response.headers.items()),
            raw.decode("utf-8", "replace"),
            truncated,
            raw,
            self._tls(final or url),
        )
        _maybe_wait(result)
        return result''',
    "impersonate.call",
)

print("done")
