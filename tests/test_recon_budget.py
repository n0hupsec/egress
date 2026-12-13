"""The recon requests are counted and the baseline path is not a constant."""
from egress.collect.recon import visitor
from egress.collect.transport import Response

BASE = "https://dmz.example/"


class Counting:
    def __init__(self):
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return Response(url, 404, {}, "")


def test_every_recon_request_is_counted():
    transport = Counting()
    result = visitor(transport, BASE)
    assert result.requests == len(transport.calls) == 6



class Redirecting:
    """Everything, baseline included, ends on the root page."""

    def __call__(self, url):
        return Response(BASE, 200, {}, "<html>root</html>")


def test_a_baseline_that_lands_on_the_root_keeps_the_root():
    result = visitor(Redirecting(), BASE)
    assert result.pages
    assert result.not_found
