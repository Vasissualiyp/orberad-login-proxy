"""The settings of `[plugins.login-proxy]`, from the config files only."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from agentctl_core.auth import clean_name
from agentctl_core.auth.exposure import ExposureError, claims_identity, parse_listen

PRESETS: dict[str, tuple[str, str, str]] = {  # preset -> (user_header, label_header, label)
    "authelia": ("remote-user", "remote-email", "Authelia"),
    "authentik": ("x-authentik-uid", "x-authentik-username", "Authentik"),
    "caddy": ("remote-user", "", "Caddy"),
    "oauth2-proxy": ("x-user", "x-email", "oauth2-proxy"),
}
DEFAULT_LABEL = "Proxy sign-in"
LABEL_MAX = 40
HEADER_RE = re.compile(r"[a-z][a-z0-9-]{0,63}")
# the server deletes or keeps these for itself
_USED = ("forwarded", "x-real-ip", "x-actl-proxy-secret", "tailscale-funnel-request")
_HEADER = {"type": "string", "pattern": "^$|^[a-z][a-z0-9-]{0,63}$", "default": ""}
SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "preset": {"type": "string", "enum": ["", *PRESETS], "default": ""},
        "user_header": _HEADER,
        "label_header": _HEADER,
        "label": {"type": "string", "minLength": 1, "maxLength": LABEL_MAX},
    },
}


@dataclass(frozen=True)
class ProxyConfig:
    user_header: str
    label_header: str = ""
    label: str = DEFAULT_LABEL


@dataclass(frozen=True)
class Settings:
    state: str  # "off" | "ok" | "invalid"
    config: ProxyConfig | None = None
    problems: tuple[str, ...] = ()
    passed: bool = True  # a listener hands the header on


OFF = Settings("off")


def header_problem(name: str) -> str | None:
    """Why this header cannot name the user; None when it can."""
    if not HEADER_RE.fullmatch(name):
        return "is not a header name in lower case"
    if not claims_identity(name):
        return "never reaches a sign-in method; use one such as remote-user"
    if name in _USED or name.startswith(("x-forwarded-", "tailscale-")):
        return "is one that the server uses itself"
    if name.startswith("cf-"):  # unsigned; Cloudflare's signed token is login-cloudflare's
        return "is Cloudflare's; use the login-cloudflare plugin"
    return None


def parse(section: object) -> Settings:
    if section is None or section == {}:
        return OFF
    if not isinstance(section, Mapping):
        return Settings("invalid", problems=("plugins.login-proxy is not a table.",))
    keys = SCHEMA["properties"]
    problems = [f"unknown setting {key!r}." for key in section if key not in keys]
    problems += [
        f"{key} is not text."
        for key in keys
        if key in section and not isinstance(section[key], str)
    ]
    if problems:
        return Settings("invalid", problems=tuple(problems))
    preset = section.get("preset", "")
    if preset and preset not in PRESETS:
        return Settings("invalid", problems=(f"preset must be one of {', '.join(PRESETS)}.",))
    user, label_header, label = PRESETS.get(preset, ("", "", DEFAULT_LABEL))
    user = section.get("user_header") or user
    label_header = section.get("label_header") or label_header
    label = section.get("label", label)
    for key, name in (("user_header", user), ("label_header", label_header)):
        if name and (why := header_problem(name)):
            problems.append(f"{key} {why}.")
    if not user:
        problems.append("set preset or user_header.")
    elif user == label_header:
        problems.append("label_header must differ from user_header.")
    if not 1 <= len(label) <= LABEL_MAX or label != clean_name(label):
        problems.append(f"label must be 1 to {LABEL_MAX} printable characters on one line.")
    if problems:
        return Settings("invalid", problems=tuple(problems))
    return Settings("ok", ProxyConfig(user, label_header, label))


def passed(config: Any, header: str) -> bool:
    """Whether a proxy listener hands this header on; without one nobody can sign in."""
    try:
        specs = [parse_listen(entry, own_uid=os.getuid()) for entry in config.get("web.listen", [])]
    except ExposureError:
        return False  # the server does not start with these
    return any(spec.trust == "proxy" and header in spec.identity_headers for spec in specs)


def from_config(config: Any) -> Settings:
    found = parse(config.get("plugins.login-proxy", {}))
    if found.config is None:
        return found
    return replace(found, passed=passed(config, found.config.user_header))
