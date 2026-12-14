"""Platform specific command emission (N-01).

The auditor's lab is Linux (SPEC §1), but the tool is developed and tried on
Windows, where getent, grep and dig do not exist. The platform comes from the
running interpreter unless a caller pins it, so a report is pasteable where it
was produced.
"""
import shlex
import sys

POSIX = {
    "internal_hostname": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "staging_hostname": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "js_endpoint": "curl -s -o /dev/null -w '%{{http_code}}' {url}",
    "admin_panel": "curl -s -o /dev/null -w '%{{http_code}}' {url}",
    "injectable_param": "curl -s {url}",
    "api_base": "curl -s -o /dev/null -w '%{{http_code}}' {url}",
    "secret_candidate": "grep -ro {value} .",
    "sourcemap": "curl -s {url}",
    "disallowed_path": "curl -s -o /dev/null -w '%{{http_code}}' {url}",
    "csp_host": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "cors_origin": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "cookie_domain": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "preconnect": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "form_action": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "redirect_target": "getent hosts {value}; curl -sS -o /dev/null -w '%{{http_code}}' http://{value}",
    "proxy_header": "curl -sI {url}",
    "security_header_absent": "curl -sI {url}",
    "cookie_flag_absent": "curl -sI {url}",
    "version_disclosure": "curl -sI {url}",
    "sri_absent": "curl -s {url}",
    "mixed_content": "curl -s {url}",
    "https_redirect_absent": "curl -sI {url}",
    "ssrf_param": "curl -s {url}",
    "known_cve": "curl -sI {url}",
    "default_page": "curl -s {url}",
    "verbose_error": "curl -s {url}",
    "auth_challenge": "curl -sI {url}",
    "html_comment": "curl -s {url}",
    "txt_token": "dig +short TXT {host}",
    "spf_include": "dig +short TXT {host}",
    "xss_indicated": "curl -s {url}",
}

WINDOWS = {
    "internal_hostname": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "staging_hostname": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "js_endpoint": "curl.exe -s -o NUL -w '%{{http_code}}' {url}",
    "admin_panel": "curl.exe -s -o NUL -w '%{{http_code}}' {url}",
    "injectable_param": "curl.exe -s {url}",
    "api_base": "curl.exe -s -o NUL -w '%{{http_code}}' {url}",
    "secret_candidate": "Get-ChildItem -Recurse -File | Select-String -SimpleMatch {value}",
    "sourcemap": "curl.exe -s {url}",
    "disallowed_path": "curl.exe -s -o NUL -w '%{{http_code}}' {url}",
    "csp_host": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "cors_origin": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "cookie_domain": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "preconnect": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "form_action": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "redirect_target": "Resolve-DnsName -Name {value} -Type A -ErrorAction SilentlyContinue; curl.exe -s -o NUL -w \"%{{http_code}}\" http://{value}",
    "proxy_header": "curl.exe -sI {url}",
    "security_header_absent": "curl.exe -sI {url}",
    "cookie_flag_absent": "curl.exe -sI {url}",
    "version_disclosure": "curl.exe -sI {url}",
    "sri_absent": "curl.exe -s {url}",
    "mixed_content": "curl.exe -s {url}",
    "https_redirect_absent": "curl.exe -sI {url}",
    "ssrf_param": "curl.exe -s {url}",
    "known_cve": "curl.exe -sI {url}",
    "default_page": "curl.exe -s {url}",
    "verbose_error": "curl.exe -s {url}",
    "auth_challenge": "curl.exe -sI {url}",
    "html_comment": "curl.exe -s {url}",
    "txt_token": "Resolve-DnsName -Name {host} -Type TXT -ErrorAction SilentlyContinue",
    "spf_include": "Resolve-DnsName -Name {host} -Type TXT -ErrorAction SilentlyContinue",
    "xss_indicated": "curl.exe -s {url}",
}


def platform_name(explicit=None):
    """The pinned platform, else the one running the interpreter."""
    if explicit:
        return explicit
    return "windows" if sys.platform.startswith("win") else "posix"


def quote(text, platform):
    """A shell literal: shlex for POSIX, doubled single quotes for PowerShell."""
    text = str(text)
    if platform == "windows":
        return "'" + text.replace("'", "''") + "'"
    return shlex.quote(text)


def for_kind(kind, *, value="", url="", host="", platform=None):
    """The command for a kind on the chosen platform, values quoted."""
    chosen = platform_name(platform)
    template = (WINDOWS if chosen == "windows" else POSIX).get(kind)
    if template is None:
        return ""
    return template.format(
        value=quote(value, chosen),
        url=quote(url, chosen),
        host=quote(host, chosen),
    )
