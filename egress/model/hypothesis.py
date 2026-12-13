"""Hypothesis + Kind types (SPEC §16, §8). TypedDict so dict-based code keeps working.

Kind = the eight §8 analyze kinds plus the observe kinds. Observation.kind is typed
as Kind; the Literal is a type hint (runtime stays permissive), and KINDS is the
runtime set used for validation.
"""
from typing import Literal, NotRequired, Optional, TypedDict, get_args

Kind = Literal[
    # §8 analyze kinds
    "js_endpoint", "api_base", "html_comment", "sourcemap", "secret_candidate",
    "txt_token", "spf_include", "disallowed_path",
    # passive leak kinds
    "csp_host", "cors_origin", "cookie_domain", "proxy_header", "preconnect",
    "form_action", "redirect_target", "security_header_absent", "cookie_flag_absent",
    "version_disclosure", "sri_absent", "mixed_content", "https_redirect_absent",
    "ssrf_param", "known_cve", "default_page", "verbose_error", "auth_challenge",
    # observe kinds
    "port_state", "dns_record", "tls_banner", "route", "iface", "neigh",
    "socket", "mount", "resolv", "rdns",
]

KINDS = frozenset(get_args(Kind))


class Reasoning(TypedDict, total=False):
    observed: list
    inference: list
    bridging_assumption: Optional[str]
    bridge_strength: Optional[str]
    what_would_change_it: dict
    open_questions: list


# Functional syntax because 'class' is a reserved word and a real SPEC §16 field.
# total=True: SPEC §16 required fields are required. The three conditional fields
# (lab_setup, why_unverified, promote_if) are marked NotRequired.
Hypothesis = TypedDict(
    "Hypothesis",
    {
        "id": str,
        "class": str,
        "source": str,
        "target": str,
        "proto": str,
        "role": str,
        "evidence": list,
        "hypothesis": str,
        "assumptions": list,
        "refuted_by": str,
        "safe_check": str,
        "command": str,
        "needs_env": str,
        "lab_setup": NotRequired[str],       # SPEC §16: only if != direct
        "p": dict,
        "confidence": str,
        "veracity": str,
        "interest": int,
        "cost": dict,
        "blast_radius": str,
        "requires": list,
        "order": int,
        "status": str,
        "reasoning": Reasoning,
        "tier": str,
        "why_unverified": NotRequired[str],  # SPEC §16: candidate only
        "promote_if": NotRequired[str],      # SPEC §16: candidate only
    },
    total=True,
)
