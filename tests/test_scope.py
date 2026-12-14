"""The declared scope."""

from egress.plan import scope


def test_an_empty_scope_covers_everything():
    assert scope.covers("http://any.example/x", ()) is True


def test_an_exact_host_is_inside():
    assert scope.covers("http://a.example/x", ("a.example",)) is True


def test_a_dot_suffix_covers_subdomains():
    assert scope.covers("http://b.a.example/x", (".a.example",)) is True


def test_a_cidr_covers_an_address():
    assert scope.covers("http://10.1.2.3/x", ("10.0.0.0/8",)) is True


def test_a_foreign_host_is_outside():
    assert scope.covers("http://other.test/x", ("a.example",)) is False


def test_a_bare_host_is_checked_without_a_scheme():
    assert scope.covers("a.example", ("a.example",)) is True


def test_the_parse_trims_and_lowercases():
    assert scope.parse(" A.example , .b.test ,10.0.0.0/8 ") == (
        "a.example",
        ".b.test",
        "10.0.0.0/8",
    )
