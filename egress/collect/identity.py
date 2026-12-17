"""The browser identity the tool presents: one Chrome build, agreed by every header.

Chrome freezes the User-Agent string per platform and moves the real values into
client hints, whose GREASE brand changes with the major version. Writing the
brand by hand goes stale silently, so it is derived the way Chromium derives it.
The TLS and HTTP/2 handshake has been identical since Chrome 152, so the profile
only has to be a Chrome one and the version lives in the strings.
"""
import re
from urllib.parse import urlsplit

CHROME_MAJOR = "154"
REFERENCE_MAJOR = CHROME_MAJOR
WINDOWS_PLATFORM = "(Windows NT 10.0; Win64; x64)"
LANGUAGE = "en-US,en;q=0.9"
# Windows builds per major, from the release tags; the fallback is only a shape.
BUILDS = {"154": "154.0.8037.57", "152": "152.0.7968.71", "151": "151.0.7940.70"}
PLATFORM_VERSION = "19.0.0"  # Windows 11 24H2 and later
_GREASE_CHARS = (" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_")
_GREASE_VERSIONS = ("8", "99", "24")
# Where each brand sits, indexed by major % 6; measured on Chrome 152 to 159.
_ORDERS = (
    ("grease", "chromium", "chrome"),
    ("grease", "chrome", "chromium"),
    ("chromium", "grease", "chrome"),
    ("chrome", "grease", "chromium"),
    ("chromium", "chrome", "grease"),
    ("chrome", "chromium", "grease"),
)


def referer_for(url):
    """What a browser would send: nothing on a typed URL, the origin on the rest."""
    parts = urlsplit(url or "")
    if not parts.netloc or parts.path in ("", "/"):
        return ""
    return f"{parts.scheme}://{parts.netloc}/"


def major_of(user_agent):

    """The Chrome major in a string, or empty when it is not a Chrome one."""
    match = re.search(r"Chrome/(\d+)", user_agent or "")
    return match.group(1) if match else ""


def major_of_profile(profile):

    """The Chrome major in a curl_cffi profile name, or empty."""
    match = re.search(r"(\d+)", profile or "")
    return match.group(1) if match else ""


def build_for(major=CHROME_MAJOR):
    """The full version a real Windows build of that major reports."""
    return BUILDS.get(str(major), f"{major}.0.0.0")


def user_agent(major=CHROME_MAJOR, platform=WINDOWS_PLATFORM):
    return (
        f"Mozilla/5.0 {platform} AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{major}.0.0.0 Safari/537.36"
    )


def grease_brand(major=CHROME_MAJOR):
    """The fake brand Chromium picks from the major: Not<X>A<Y>Brand."""
    major = int(major)
    left = _GREASE_CHARS[major % len(_GREASE_CHARS)]
    right = _GREASE_CHARS[(major + 1) % len(_GREASE_CHARS)]
    return f"Not{left}A{right}Brand", _GREASE_VERSIONS[major % 3]


def sec_ch_ua(major=CHROME_MAJOR):
    """Sec-CH-UA exactly as Chromium builds it for this major."""
    major = int(major)
    brand, version = grease_brand(major)
    parts = {
        "grease": f'"{brand}";v="{version}"',
        "chromium": f'"Chromium";v="{major}"',
        "chrome": f'"Google Chrome";v="{major}"',
    }
    return ", ".join(parts[name] for name in _ORDERS[major % 6])


def full_version_list(major=CHROME_MAJOR):
    """Sec-CH-UA-Full-Version-List, with the GREASE entry padded to four parts."""
    major = int(major)
    brand, version = grease_brand(major)
    full = build_for(major)
    parts = {
        "grease": f'"{brand}";v="{version}.0.0.0"',
        "chromium": f'"Chromium";v="{full}"',
        "chrome": f'"Google Chrome";v="{full}"',
    }
    return ", ".join(parts[name] for name in _ORDERS[major % 6])


def hints(major=CHROME_MAJOR):
    """Every client hint a Windows Chrome sends, in the order it sends them."""
    major = str(major)
    return {
        "sec-ch-ua": sec_ch_ua(major),
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-ua-full-version-list": full_version_list(major),
        "sec-ch-ua-arch": '"x86"',
        "sec-ch-ua-bitness": '"64"',
        "sec-ch-ua-wow64": "?0",
        "sec-ch-ua-model": '""',
        "sec-ch-ua-platform-version": f'"{PLATFORM_VERSION}"',
    }