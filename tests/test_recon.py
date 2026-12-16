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


def _response(body="", url="", status=200, headers=None, raw=b""):
    return Response(url, status, headers or {}, body, raw=raw)


def _page(url, fixture, server="nginx"):
    return recon.Page(url, 200, {"server": server}, _fixture(fixture))


# --- acceptance 1: the fake counts calls ------------------------------------
def test_transport_receives_the_static_paths_in_order():
    fake = Fake({BASE + "/robots.txt": _response(), BASE + "/sitemap.xml": _response(),
                   BASE + "/security.txt": _response()})
    recon.visitor(fake, BASE)
    assert [call for call in fake.calls if "/.well-known/" not in call] == [
        BASE, BASE + "/robots.txt", BASE + "/sitemap.xml",
        BASE + "/security.txt", BASE + "/humans.txt",
    ]


def test_max_pages_is_respected():
    fake = Fake({BASE + path: _response() for path in recon.STATIC_PATHS})
    recon.visitor(fake, BASE, max_pages=2)
    assert len([call for call in fake.calls if call != BASE and "/.well-known/" not in call]) == 2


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
    assert [call for call in fake.calls if "/.well-known/" not in call] == [
        BASE, BASE + "/robots.txt", BASE + "/sitemap.xml",
        BASE + "/security.txt", BASE + "/humans.txt",
    ]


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

# --- the root, the port, the favicon and the labels -------------------------
def test_the_root_is_fetched_first():
    fake = Fake({BASE: _response("<html></html>"), BASE + "/robots.txt": _response()})
    result = recon.visitor(fake, BASE, max_pages=1)
    assert fake.calls[0] == BASE
    assert result.pages[0].url == BASE


def test_a_default_port_redirect_stays_in_scope():
    base = "http://dmz.example/"
    fake = Fake({
        base: _response(),
        base + "robots.txt": _response(url="http://dmz.example:80/robots.txt"),
    })
    result = recon.visitor(fake, base, max_pages=1)
    assert result.out_of_scope == []
    assert any(page.url.endswith(":80/robots.txt") for page in result.pages)


def test_a_root_landing_on_robots_is_still_read():
    fake = Fake({
        BASE: _response("Disallow: /admin", url=BASE + "/robots.txt"),
        BASE + "/sitemap.xml": _response(),
        BASE + "/security.txt": _response(),
    })
    result = recon.visitor(fake, BASE, max_pages=2)
    assert result.disallow == ["/admin"]
    assert [call for call in fake.calls if "/.well-known/" not in call] == [BASE, BASE + "/sitemap.xml", BASE + "/security.txt"]


def test_the_favicon_is_hashed_from_bytes():
    raw = b"\x00\xff"
    fake = Fake({BASE + path: _response() for path in recon.STATIC_PATHS})
    fake.pages[BASE] = _response()
    fake.pages[BASE + "/favicon.ico"] = _response("\x00\xff", raw=raw)
    result = recon.visitor(fake, BASE, max_pages=6)
    assert result.favicon_hash == recon.hashlib.sha256(raw).hexdigest()[:16]


def test_volatile_headers_do_not_split_clusters():
    left = recon.Page("u1", 200, {"server": "nginx", "date": "1"}, "x")
    right = recon.Page("u2", 200, {"server": "nginx", "date": "2"}, "x")
    assert recon.fingerprint(left) == recon.fingerprint(right)


def test_a_hint_must_be_a_whole_label_segment():
    assert recon.score_name("db.example") > recon.score_name("adblock.example")


def test_a_later_label_scores():
    assert recon.score_name("api.vpn.example") > recon.score_name("api.example")


def test_ranking_lowercases_and_dedupes():
    shown, rest = recon.rank_subdomains(["DB.example", "db.example", "api.example"])
    assert shown == ["db.example", "api.example"]
    assert rest == []


# --- the 404 baseline (SPEC 7) ----------------------------------------------
def test_the_baseline_is_fetched_and_kept_apart():
    fake = Fake({BASE: _response("<html>home</html>")})
    result = recon.visitor(fake, BASE, max_pages=0)
    assert len(result.not_found) == 1
    assert result.not_found[0].url.startswith(BASE + "/.well-known/")
    assert all(page.url != result.not_found[0].url for page in result.pages)


def test_identical_home_and_baseline_raise_catch_all():
    from egress.infer import honeypot_signals

    def fake(url):
        status = 404 if "/.well-known/" in url else 200
        return _response("same body", url=url, status=status)
    result = recon.visitor(fake, BASE, max_pages=0)
    signal = honeypot_signals.catch_all(list(result.pages) + list(result.not_found))
    assert signal is not None
    assert "catch-all" in signal.explanation

def test_a_nested_sitemap_is_fetched():
    fake = Fake({
        BASE: _response(),
        BASE + "/sitemap.xml": _response(
            "<sitemapindex><sitemap><loc>/nested.xml</loc></sitemap></sitemapindex>"
        ),
        BASE + "/nested.xml": _response("<urlset><loc>/api/v1</loc></urlset>"),
    })
    result = recon.visitor(fake, BASE, max_pages=4)
    assert any(page.url.endswith("/nested.xml") for page in result.pages)
