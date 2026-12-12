"""Ticket 10 - visitor recon against a counting fake transport."""
import pathlib

from egress.collect import recon
from egress.collect.transport import Response

BASE = "https://dmz.example"
FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def _fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.pages.get(url, _response("", url=url, status=404))


def _response(body="", url="", status=200, headers=None):
    return Response(url, status, headers or {}, body)


def _page(url, fixture, server="nginx"):
    return recon.Page(url, 200, {"server": server}, _fixture(fixture))


# --- acceptance 1: the fake counts calls ------------------------------------
def test_transport_receives_the_static_paths_in_order():
    fake = Fake({BASE + "/robots.txt": _response(), BASE + "/sitemap.xml": _response(),
                   BASE + "/security.txt": _response()})
    recon.visitor(fake, BASE)
    assert fake.calls == [BASE, BASE + "/robots.txt", BASE + "/sitemap.xml"]


def test_max_pages_is_respected():
    fake = Fake({BASE + path: _response() for path in recon.STATIC_PATHS})
    recon.visitor(fake, BASE, max_pages=2)
    assert len([call for call in fake.calls if call != BASE]) == 2


# --- acceptance 2: external redirects ---------------------------------------
def test_external_redirect_is_reported_and_not_probed():
    fake = Fake({
        BASE + "/robots.txt": _response("", url="https://otro.example/robots.txt", status=302),
        BASE + "/sitemap.xml": _response("<urlset/>"),
        BASE + "/security.txt": _response(""),
    })
    result = recon.visitor(fake, BASE)
    assert result.out_of_scope == ["https://otro.example/robots.txt"]
    assert all("otro.example" not in page.url for page in result.pages)
    assert fake.calls == [BASE, BASE + "/robots.txt", BASE + "/sitemap.xml", BASE + "/security.txt"]


# --- acceptance 3: robots ---------------------------------------------------
def test_robots_disallow_is_captured():
    fake = Fake({BASE + "/robots.txt": _response(_fixture("recon_robots.txt"))})
    result = recon.visitor(fake, BASE, max_pages=1)
    assert result.disallow == ["/admin", "/backup"]


def test_favicon_hash_is_recorded():
    fake = Fake({BASE + path: _response("x") for path in recon.STATIC_PATHS})
    result = recon.visitor(fake, BASE, max_pages=6)
    assert len(result.favicon_hash) == 16


# --- acceptance 4: fingerprint clusters ------------------------------------
def test_cluster_keeps_one_representative_per_fingerprint():
    pages = [
        _page("a", "recon_page_a.html"),
        _page("b", "recon_page_b.html"),
        _page("c", "recon_page_c.html"),
    ]
    groups = recon.cluster(pages)
    assert len(groups) == 2
    assert sorted(groups.values()) == [1, 2]
    assert len(recon.representatives(pages)) == 2


def test_different_headers_split_the_cluster():
    pages = [_page("a", "recon_page_a.html"), _page("b", "recon_page_a.html", "apache")]
    assert len(recon.cluster(pages)) == 2


# --- acceptance 5: ranking --------------------------------------------------
def test_ranking_orders_by_interest_and_all_exposes_the_rest():
    hosts = ["www.example.com", "jump.example.com", "dev.example.com", "mail.example.com"]
    shown, rest = recon.rank_subdomains(hosts, limit=2)
    assert shown[0] == "jump.example.com"
    assert set(shown) | set(rest) == set(hosts)
    assert rest


def test_ranking_deduplicates():
    shown, rest = recon.rank_subdomains(["a.example.com", "a.example.com"])
    assert shown == ["a.example.com"]
    assert rest == []