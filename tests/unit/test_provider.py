import logging
from typing import Any

import pytest
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore

from actl_login_proxy import config
from actl_login_proxy.provider import CODES, ProxyProvider, hint
from actl_login_proxy.seen import Seen

AGENT = "Mozilla/5.0 Firefox/120.0"
AUTHELIA = config.parse({"preset": "authelia"})
BAD_VALUES = [
    "",
    " alice",
    "alice ",
    "al ice",
    "al\tice",
    "alice,bob",
    "alicé",
    "al\x00ice",
    "alice\n",
    "a" * 256,
]


def context(user: str | None = "alice", trust: str = "proxy", **headers: str) -> LoginContext:
    sent = {name.replace("_", "-"): value for name, value in headers.items()}
    if user is not None:
        sent["remote-user"] = user
    return LoginContext(
        public_origin="http://localhost:8790",
        secure=True,
        rp_id="localhost",
        listener="default",
        trust=trust,
        client="192.0.2.7",
        user_agent=AGENT,
        headers=sent,
    )


@pytest.fixture
def seen(tmp_path) -> Seen:
    return Seen(JsonStore(tmp_path / "seen.json"))


def make(seen: Seen, settings: config.Settings = AUTHELIA) -> ProxyProvider:
    return ProxyProvider(lambda: settings, seen)


def refusal(provider: ProxyProvider, ctx: LoginContext, body: Any = None) -> str:
    with pytest.raises(Denied) as found:
        provider.verify(ctx, body or {})
    assert found.value.code in CODES
    return found.value.code


def test_verified_identity(seen: Seen) -> None:
    identity = make(seen).verify(context(remote_email="alice@example.com"), {})
    assert (identity.provider, identity.subject) == ("login-proxy", "alice")
    assert identity.amr == ("sso",)
    assert identity.label == "alice@example.com"
    assert identity.device_hint == hint("alice", AGENT)


@pytest.mark.parametrize("trust", ["none", "tailscale"])
def test_only_on_proxy_trust(seen: Seen, trust: str) -> None:
    provider = make(seen)
    assert refusal(provider, context(trust=trust)) == "untrusted"
    state = provider.available(context(trust=trust))
    assert (state.ok, state.reason) == (False, "Only through the trusted proxy.")
    assert provider.available(context()).ok
    assert seen.rows() == []


def test_missing_header(seen: Seen) -> None:
    assert make(seen).configured() is True  # not a matter of the request
    assert not make(seen).available(context(user=None)).ok
    assert refusal(make(seen), context(user=None)) == "header_missing"


@pytest.mark.parametrize("value", BAD_VALUES)
def test_value_rules(seen: Seen, value: str) -> None:
    assert refusal(make(seen), context(user=value)) == "header_value"


@pytest.mark.parametrize("value", ["a" * 255, "alice@example.com", "ALICE"])
def test_value_rules_accept(seen: Seen, value: str) -> None:
    assert make(seen).verify(context(user=value), {}).subject == value


def test_no_case_folding(seen: Seen) -> None:
    provider = make(seen)
    upper = provider.verify(context(user="Alice"), {})
    lower = provider.verify(context(user="alice"), {})
    assert (upper.subject, lower.subject) == ("Alice", "alice")
    assert upper.device_hint != lower.device_hint


@pytest.mark.parametrize("label", ["al\x07ice", "a" * 256, "", "alicé"])
def test_bad_label_is_dropped_not_refused(seen: Seen, label: str) -> None:
    identity = make(seen).verify(context(remote_email=label), {})
    assert (identity.subject, identity.label) == ("alice", "alice")  # named by the user instead


def test_purposes(seen: Seen) -> None:
    provider = make(seen)
    for purpose in ("enrol", "step_up", None):
        with pytest.raises(Denied):
            provider.begin(context(), {"purpose": purpose})
        assert refusal(provider, context(), {"purpose": purpose}) == "purpose"
    assert provider.begin(context(), {}) == {}
    assert provider.begin(context(), {"purpose": "login"}) == {}
    with pytest.raises(Denied):
        provider.enrol(context(), {})


@pytest.mark.parametrize("settings", [config.OFF, config.parse({"preset": "x"})])
def test_unavailable_when_settings_broken(seen: Seen, settings: config.Settings) -> None:
    provider = make(seen, settings)
    assert provider.configured() is False
    assert refusal(provider, context()) == "unavailable"
    reason = provider.available(context()).reason
    off = "Not set up on this server."
    invalid = "The settings are not valid; run actl login-proxy check on the host."
    assert reason == (off if settings.state == "off" else invalid)
    assert provider.label == "Proxy sign-in"


def test_label_follows_the_settings(seen: Seen) -> None:
    assert make(seen).label == "Authelia"


def test_seen_only_for_verified(seen: Seen) -> None:
    provider = make(seen)
    for value in BAD_VALUES:
        refusal(provider, context(user=value))
    refusal(provider, context(user=None))
    refusal(provider, context(trust="none"))
    refusal(provider, context(), {"purpose": "enrol"})
    assert seen.rows() == []
    provider.verify(context(), {})
    assert [row["subject"] for row in seen.rows()] == ["alice"]


def test_core_confirmation_body(seen: Seen) -> None:
    assert make(seen).verify(context(), {"purpose": "login"}).subject == "alice"


def test_no_header_value_in_logs(seen: Seen, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    provider = make(seen)
    for value in ["secret value", "secret,value", "secretvalué"]:
        refusal(provider, context(user=value, remote_email="secret-label"))
    refusal(provider, context(user="secretuser", trust="none"))
    assert "secret" not in caplog.text
