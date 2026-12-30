"""The sign-in method: the user a trusted proxy names in a header."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from typing import Any

from agentctl_core.auth import clean_name
from agentctl_core.auth.types import Availability, Identity, LoginContext, Subject
from agentctl_core.kernel.errors import Denied

from actl_login_proxy import config
from actl_login_proxy.seen import Seen

# printable ASCII without space or comma: no look-alikes, no list folded into one value
SUBJECT_RE = re.compile(r"[\x21-\x2b\x2d-\x7e]{1,255}")
LABEL_RE = re.compile(r"[\x20-\x7e]{1,255}")
CODES = ("purpose", "untrusted", "unavailable", "header_missing", "header_value")
HINT_VERSION = "v1"
NO_AGENT = "\x00none"


def browser_kind(user_agent: str) -> str:
    """The User-Agent without digits, dots and underscores, so an update of the browser or the
    system (iOS writes `17_1_2`) keeps the hint."""
    kind = re.sub(r"[0-9._]", "", user_agent)
    return kind if kind else NO_AGENT


def hint(subject: str, user_agent: str) -> str:
    data = "\x00".join((HINT_VERSION, "login-proxy", subject, browser_kind(user_agent)))
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _require_login(body: Mapping[str, Any]) -> None:
    if body.get("purpose", "login") != "login":
        raise Denied("purpose")


class ProxyProvider:
    id = "login-proxy"
    kind = "ambient"
    sso = True
    needs = frozenset({"listener:proxy"})
    settings = config.SCHEMA

    def __init__(self, settings: Callable[[], config.Settings], seen: Seen) -> None:
        self._settings = settings
        self._seen = seen

    @property
    def label(self) -> str:
        found = self._settings().config
        return found.label if found else config.DEFAULT_LABEL

    def configured(self) -> bool:
        """With False a listed user counts for nothing: the settings cannot work, or no listener
        hands the user header on."""
        found = self._settings()
        return found.state == "ok" and found.passed

    def available(self, ctx: LoginContext) -> Availability:
        found = self._settings()
        state = found.state
        if state == "off":
            return Availability(False, "Not set up on this server.")
        if state != "ok":
            why = "The settings are not valid; run actl login-proxy check on the host."
            return Availability(False, why)
        if ctx.trust != "proxy":
            return Availability(False, "Only through the trusted proxy.")
        # Without its header the method cannot work here (another proxy's listener): say so, and
        # spare the login page a sign-in that is refused.
        if found.config is None or found.config.user_header not in ctx.headers:
            return Availability(False, "The proxy names no user on this request.")
        return Availability(True)

    def begin(self, ctx: LoginContext, body: Mapping[str, Any]) -> dict[str, Any]:
        _require_login(body)
        return {}

    def verify(self, ctx: LoginContext, body: Mapping[str, Any]) -> Identity:
        _require_login(body)
        if ctx.trust != "proxy":
            raise Denied("untrusted")
        found = self._settings()
        if found.state != "ok" or found.config is None:
            raise Denied("unavailable")
        value = ctx.headers.get(found.config.user_header)
        if value is None:
            raise Denied("header_missing")
        if not SUBJECT_RE.fullmatch(value):
            raise Denied("header_value")
        label = ctx.headers.get(found.config.label_header, "") if found.config.label_header else ""
        label = clean_name(label) if LABEL_RE.fullmatch(label) else ""
        self._seen.note(value, label, ctx.client)
        device_hint = hint(value, ctx.user_agent)
        shown = label or clean_name(value)  # the device is named by it
        return Identity(self.id, value, amr=("sso",), device_hint=device_hint, label=shown)

    def enrol(self, ctx: LoginContext, body: Mapping[str, Any]) -> Subject:
        raise Denied("purpose")

    def forget(self, subject: Subject) -> None:
        """Nothing is kept per identity."""
