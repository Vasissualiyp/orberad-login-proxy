import pytest
from orberad.kernel.config import Config

from orberad_login_proxy import config

ROWS = {
    "authelia": ("remote-user", "remote-email", "Authelia"),
    "authentik": ("x-authentik-uid", "x-authentik-username", "Authentik"),
    "caddy": ("remote-user", "", "Caddy"),
    "oauth2-proxy": ("x-user", "x-email", "oauth2-proxy"),
}

SOCKET = {"address": "unix:/run/x/proxy.sock", "trust": "proxy"}


def test_empty_section_is_off() -> None:
    assert config.parse({}) == config.OFF
    assert config.parse(None) == config.OFF
    assert config.from_config(Config({})) == config.OFF


@pytest.mark.parametrize("preset", list(ROWS))
def test_each_preset_fills_headers(preset: str) -> None:
    found = config.parse({"preset": preset})
    assert found.state == "ok", found.problems
    assert found.config == config.ProxyConfig(*ROWS[preset])


def test_explicit_keys_win_over_preset() -> None:
    section = {"preset": "authelia", "user_header": "x-user", "label_header": "x-email"}
    found = config.parse({**section, "label": "Door"})
    assert found.config == config.ProxyConfig("x-user", "x-email", "Door")
    alone = config.parse({"user_header": "x-auth-request-user"})
    assert alone.config == config.ProxyConfig("x-auth-request-user", "", "Proxy sign-in")


@pytest.mark.parametrize(
    "name",
    [
        "Remote-User",
        "x-forwarded-user",
        "tailscale-user-login",
        "x-orberad-proxy-secret",
        "x-real-ip",
        "forwarded",
        "my-user",
        "remote_user",
        "remote-" + "a" * 58,
        "remote-user\n",
        "cf-access-authenticated-user-email",
        "cf-access-jwt-assertion",
    ],
)
def test_rule_h(name: str) -> None:
    assert config.header_problem(name)
    assert config.parse({"user_header": name}).state == "invalid"
    assert config.parse({"preset": "authelia", "label_header": name}).state == "invalid"


@pytest.mark.parametrize("name", ["remote-user", "x-user", "x-authentik-uid", "remote-" + "a" * 57])
def test_rule_h_accepts(name: str) -> None:
    assert config.header_problem(name) is None


def test_label_rules() -> None:
    for label in ("", "a" * 41, " Door", "Door ", "Do\nor", "Do  or", 7):
        assert config.parse({"preset": "caddy", "label": label}).state == "invalid", label
    for label in ("a", "a" * 40, "Front door"):
        assert config.parse({"preset": "caddy", "label": label}).config.label == label


@pytest.mark.parametrize(
    "section",
    [
        {"preset": "authelia", "users": "alice"},
        {"preset": "other"},
        {"preset": ["authelia"]},
        {"preset": 1},
        {"user_header": 5},
        {"preset": "authelia", "label_header": False},
        "authelia",
        [],
    ],
)
def test_unknown_key_and_wrong_types(section: object) -> None:
    found = config.parse(section)
    assert found.state == "invalid"
    assert found.problems
    assert found.config is None


def test_section_without_user_header_is_invalid() -> None:
    for section in ({"label": "Door"}, {"preset": ""}, {"label_header": "remote-email"}):
        found = config.parse(section)
        assert found.state == "invalid"
        assert "set preset or user_header." in found.problems


def test_label_header_must_differ() -> None:
    found = config.parse({"preset": "authelia", "label_header": "remote-user"})
    assert found.state == "invalid"


@pytest.mark.parametrize(
    ("listen", "passed"),
    [
        ([{**SOCKET, "identity_headers": ["remote-user"]}], True),
        ([{"address": "127.0.0.1:8790"}, {**SOCKET, "identity_headers": ["remote-user"]}], True),
        ([SOCKET], False),
        ([{"address": "127.0.0.1:8790"}], False),
        ([{"address": "nowhere"}], False),
    ],
)
def test_whether_a_proxy_listener_hands_the_header_on(listen, passed):
    data = {"plugins": {"login-proxy": {"preset": "authelia"}}, "web": {"listen": listen}}
    assert config.from_config(Config(data)).passed is passed
