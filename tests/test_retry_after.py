"""F3.5: a 429 or 503 with a numeric Retry-After waits before returning."""
from egress.collect import pace
from egress.collect import transport as transport_mod


class _FakeResponse:
    def __init__(self, status, headers):
        self.status = status
        self.headers = headers

    def read(self, n=-1):
        return b""

    def read1(self, n=-1):
        return b""

    def geturl(self):
        return "https://dmz.example/"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self, response):
        self._response = response

    def open(self, request, timeout=None):
        return self._response


def _transport(status, headers):
    return transport_mod.HttpTransport(
        timeout=1.0, opener=_Opener(_FakeResponse(status, headers))
    )


def _capture(monkeypatch):
    waited = []
    monkeypatch.setattr(transport_mod.pace, "wait_exact", lambda seconds: waited.append(seconds))
    return waited


def test_retry_after_on_429_waits(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(429, {"Retry-After": "2"})("https://dmz.example/")
    assert waited == [2.0]


def test_retry_after_on_503_waits(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(503, {"Retry-After": "5"})("https://dmz.example/")
    assert waited == [5.0]


def test_retry_after_is_capped_at_thirty(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(429, {"Retry-After": "120"})("https://dmz.example/")
    assert waited == [30.0]


def test_no_retry_after_header_does_not_wait(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(429, {})("https://dmz.example/")
    assert waited == []


def test_a_non_numeric_retry_after_does_not_wait(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(429, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"})("https://dmz.example/")
    assert waited == []


def test_a_200_does_not_wait(monkeypatch):
    waited = _capture(monkeypatch)
    _transport(200, {"Retry-After": "2"})("https://dmz.example/")
    assert waited == []


def test_wait_exact_sleeps_the_value():
    slept = []
    pace.wait_exact(2.0, sleep=slept.append)
    assert slept == [2.0]


def test_wait_exact_ignores_zero_and_garbage():
    slept = []
    for value in (0, 0.0, None, "nope", -1):
        pace.wait_exact(value, sleep=slept.append)
    assert slept == []


def test_wait_still_never_sleeps_on_equal_bounds():
    slept = []
    pace.wait((1.0, 1.0), sleep=slept.append)
    assert slept == []
