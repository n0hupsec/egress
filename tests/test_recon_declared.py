"""Declared resources: absolute same-host URLs are fetched too."""
from egress.collect import recon
from egress.collect.transport import Response

BASE = "https://dmz.example"


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.pages.get(url, Response(url, 404, {}, ""))


def _page(body):
    return Response(BASE + "/", 200, {}, body)


def test_a_declared_absolute_resource_on_the_same_host_is_fetched():
    fake = Fake({BASE + "/": _page('<script src="https://dmz.example/app.js"></script>'),
                 BASE + "/app.js": Response(BASE + "/app.js", 200, {}, "js")})
    recon.visitor(fake, BASE + "/", max_pages=1)
    assert BASE + "/app.js" in fake.calls


def test_a_declared_relative_resource_is_fetched():
    fake = Fake({BASE + "/": _page('<script src="app.js"></script>'),
                 BASE + "/app.js": Response(BASE + "/app.js", 200, {}, "js")})
    recon.visitor(fake, BASE + "/", max_pages=1)
    assert BASE + "/app.js" in fake.calls


def test_a_declared_resource_on_another_host_is_not_fetched():
    fake = Fake({BASE + "/": _page('<script src="https://cdn.example.com/x.js"></script>')})
    recon.visitor(fake, BASE + "/", max_pages=1)
    assert not any("cdn.example.com" in call for call in fake.calls)
