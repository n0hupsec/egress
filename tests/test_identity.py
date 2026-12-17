"""The presented identity: one Chrome build, hints derived as Chromium does."""
from egress.collect import identity


def test_the_string_is_the_profile_major_on_windows():
    ua = identity.user_agent("154")
    assert ua == (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
    )


def test_the_grease_brand_matches_chrome_154():
    assert identity.grease_brand("154") == ("Not A(Brand", "99")
    assert identity.sec_ch_ua("154") == (
        '"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"'
    )


def test_the_grease_brand_matches_chrome_159():
    assert identity.grease_brand("159") == ("Not/A)Brand", "8")
    assert identity.sec_ch_ua("159") == (
        '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'
    )


def test_two_versions_differ_in_brand_and_order():
    assert identity.sec_ch_ua("155") != identity.sec_ch_ua("156")


def test_the_full_version_list_carries_the_real_build():
    assert identity.full_version_list("154").startswith('"Chromium";v="154.0.8037.57"')
    assert '"Not A(Brand";v="99.0.0.0"' in identity.full_version_list("154")


def test_the_hints_are_the_nine_chrome_sends_in_order():
    hints = identity.hints("154")
    assert list(hints) == [
        "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
        "sec-ch-ua-full-version-list", "sec-ch-ua-arch", "sec-ch-ua-bitness",
        "sec-ch-ua-wow64", "sec-ch-ua-model", "sec-ch-ua-platform-version",
    ]
    assert hints["sec-ch-ua-platform"] == '"Windows"'
    assert hints["sec-ch-ua-arch"] == '"x86"'
    assert hints["sec-ch-ua-bitness"] == '"64"'
    assert hints["sec-ch-ua-platform-version"] == '"19.0.0"'


def test_the_major_comes_from_the_string():
    assert identity.major_of(identity.user_agent("152")) == "152"
    assert identity.major_of("curl/8.0") == ""


def test_the_language_is_english():
    assert identity.LANGUAGE.startswith("en-US")


def test_major_of_profile_reads_the_profile_suffix():
    assert identity.major_of_profile("chrome157") == "157"
    assert identity.major_of_profile("chrome152_macos") == "152"
    assert identity.major_of_profile("safari17_0") == "17"
    assert identity.major_of_profile("") == ""


def test_a_profile_name_is_not_a_user_agent():
    assert identity.major_of("chrome157") == ""
