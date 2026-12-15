"""The visitor paces between fetches, never before the first."""
from egress.collect import recon, transport


class _Fake:
    def __init__(self):
        self.urls = []

    def __call__(self, url, follow=True):
        self.urls.append(url)
        return transport.Response(url, 200, transport.Headers(), "<html></html>")


def test_pace_runs_between_fetches_and_not_before_the_first():
    fake = _Fake()
    pauses = []
    result = recon.visitor(
        fake, "http://a.example/", max_pages=2, pace=lambda: pauses.append(1)
    )
    assert len(fake.urls) == 4
    assert len(pauses) == 3
    assert result.requests == 4


def test_without_pace_nothing_waits():
    fake = _Fake()
    result = recon.visitor(fake, "http://a.example/", max_pages=2)
    assert len(fake.urls) == 4
    assert result.requests == 4


def test_the_passive_window_stays_short():
    low, high = recon.PASSIVE_WINDOW
    assert 0 < low < high <= 0.2
