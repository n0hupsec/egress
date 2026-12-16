"""The default identity: the newest Chrome profile, never a dead run."""
from egress.collect import impersonate


def test_the_highest_chrome_profile_is_the_default(monkeypatch):
    monkeypatch.setattr(
        impersonate, "_supported_profiles", lambda: {"chrome", "chrome131", "chrome154"}
    )
    assert impersonate.resolve_profile(impersonate.WINDOWS_PROFILE) == ("chrome154", "")


def test_a_macos_profile_never_wins_the_default(monkeypatch):
    monkeypatch.setattr(
        impersonate, "_supported_profiles", lambda: {"chrome152", "chrome152_macos"}
    )
    assert impersonate.resolve_profile("") == ("chrome152", "")


def test_a_known_explicit_profile_is_kept(monkeypatch):
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: {"chrome", "safari17_0"})
    assert impersonate.resolve_profile("safari17_0") == ("safari17_0", "")


def test_an_unknown_profile_falls_back_instead_of_dying(monkeypatch):
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: {"chrome"})
    profile, note = impersonate.resolve_profile("chrome110")
    assert profile == "chrome"
    assert "chrome110" in note


def test_the_chrome_alias_is_not_reported_as_unknown(monkeypatch):
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: {"chrome154"})
    assert impersonate.resolve_profile("chrome") == ("chrome154", "")


def test_without_a_profile_list_nothing_is_downgraded(monkeypatch):
    monkeypatch.setattr(impersonate, "_supported_profiles", lambda: None)
    assert impersonate.resolve_profile("edge101") == ("edge101", "")