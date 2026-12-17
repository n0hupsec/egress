"""F1.2/F1.3/F1.4: Chrome header order and Sec-Fetch-* by resource type."""
from egress.collect import transport

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
)

EXPECTED_ORDER = (
    "Connection",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-model",
    "sec-ch-ua-platform-version",
    "Upgrade-Insecure-Requests",
    "User-Agent",
    "Accept",
    "Sec-Fetch-Site",
    "Sec-Fetch-Mode",
    "Sec-Fetch-User",
    "Sec-Fetch-Dest",
    "Accept-Encoding",
    "Accept-Language",
    "Referer",
    "Cookie",
)


def _headers(**over):
    kwargs = dict(
        user_agent=UA,
        referer="https://dmz.example/",
        browser=True,
        language="en-US,en;q=0.9",
        cookie="a=b",
        dest="document",
        same_origin=True,
    )
    kwargs.update(over)
    return transport._headers(**kwargs)


def test_the_header_order_matches_chrome():
    headers = _headers()
    assert list(headers) == list(EXPECTED_ORDER)


def test_the_constant_matches_the_expected_order():
    assert tuple(transport.CHROME_HEADER_ORDER) == EXPECTED_ORDER


def test_no_header_outside_the_order():
    headers = _headers()
    assert set(headers) <= set(EXPECTED_ORDER)


def test_connection_is_present_in_the_stdlib_client():
    assert _headers()["Connection"] == "close"


def test_document_sec_fetch_is_a_navigation():
    headers = _headers(dest="document", same_origin=False)
    assert headers["Sec-Fetch-Site"] == "none"
    assert headers["Sec-Fetch-Mode"] == "navigate"
    assert headers["Sec-Fetch-User"] == "?1"
    assert headers["Sec-Fetch-Dest"] == "document"


def test_same_origin_script_sec_fetch():
    headers = _headers(dest="script", same_origin=True)
    assert headers["Sec-Fetch-Site"] == "same-origin"
    assert headers["Sec-Fetch-Mode"] == "no-cors"
    assert headers["Sec-Fetch-Dest"] == "script"
    assert "Sec-Fetch-User" not in headers


def test_cross_site_script_sec_fetch():
    headers = _headers(dest="script", same_origin=False)
    assert headers["Sec-Fetch-Site"] == "cross-site"


def test_dest_for_extension():
    assert transport._dest_for("https://dmz.example/") == "document"
    assert transport._dest_for("https://dmz.example/app.js") == "script"
    assert transport._dest_for("https://dmz.example/style.css") == "style"
    assert transport._dest_for("https://dmz.example/logo.png") == "image"
    assert transport._dest_for("https://dmz.example/data.json") == "empty"
