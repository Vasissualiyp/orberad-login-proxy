import re

from orberad_login_proxy.provider import NO_AGENT, browser_kind, hint

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Firefox/120.0"
CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"


def test_update_keeps_hint() -> None:
    assert hint("alice", "Firefox/120.0") == hint("alice", "Firefox/121.0.1")


def test_system_update_keeps_hint() -> None:
    """iOS writes its version with underscores, and the count of parts changes with updates."""
    old = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_2 like Mac OS X) Version/17.1 Safari/604.1"
    new = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) Version/17.2 Safari/604.1"
    assert hint("alice", old) == hint("alice", new)


def test_other_browser_other_hint() -> None:
    assert hint("alice", FIREFOX) != hint("alice", CHROME)


def test_other_user_other_hint() -> None:
    assert hint("alice", FIREFOX) != hint("bob", FIREFOX)


def test_empty_agent_has_its_own_value() -> None:
    assert browser_kind("") == NO_AGENT
    assert browser_kind("1.2.3") == NO_AGENT
    assert hint("alice", "") == hint("alice", "99")
    for agent in ("a", "none", "\x00non", FIREFOX):
        assert hint("alice", "") != hint("alice", agent)


def test_hint_shape() -> None:
    assert re.fullmatch(r"[0-9a-f]{32}", hint("alice", FIREFOX))
    assert re.fullmatch(r"[0-9a-f]{32}", hint("alice", "\udcff"))
