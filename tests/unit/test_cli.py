import argparse
import io
import json
from types import SimpleNamespace
from typing import Any

import pytest
from orberad.auth.identities import Identities
from orberad.kernel.clock import SystemClock
from orberad.kernel.config import Config
from orberad.kernel.paths import Paths
from orberad.kernel.store import JsonStore

from orberad_login_proxy.cli import COMMAND, HELPER
from orberad_login_proxy.provider import SUBJECT_RE
from orberad_login_proxy.seen import Seen

UNIX = {"address": "unix:/run/x/proxy.sock", "trust": "proxy"}
TCP = {
    "address": "127.0.0.1:8792",
    "trust": "proxy",
    "proxy_peers": ["127.0.0.1"],
    "proxy_secret_file": "/run/x/secret",
}
HEADERS = ["remote-user", "remote-email"]


def settings(listener: dict | None = None, **extra: Any) -> dict[str, Any]:
    listener = {**UNIX, "identity_headers": HEADERS} if listener is None else listener
    return {
        "web": {"public_url": "https://agents.example.com", "listen": [listener]},
        "plugins": {"login-proxy": {"preset": "authelia"}},
        **extra,
    }


def run(data: dict[str, Any], *argv: str) -> tuple[int, str]:
    parser = argparse.ArgumentParser()
    COMMAND.configure(parser)
    args = parser.parse_args(list(argv))
    args.booted = SimpleNamespace(config=Config(data), paths=Paths.from_env(), clock=SystemClock())
    out = io.StringIO()
    return COMMAND.run(args, out), out.getvalue()


def checks(data: dict[str, Any]) -> tuple[int, dict[str, dict]]:
    status, text = run(data, "check", "--json")
    return status, {item["id"]: item for item in json.loads(text)["checks"]}


def test_check_off_fails() -> None:
    status, text = run({}, "check")
    assert status == 1
    assert "fail  config" in text
    assert '      [plugins.login-proxy]\n      preset = "authelia"\n' in text


def test_check_invalid_names_every_problem() -> None:
    data = settings()
    data["plugins"]["login-proxy"] = {"nope": "1", "preset": 2}
    status, found = checks(data)
    assert status == 1
    assert "nope" in found["config"]["detail"] and "preset" in found["config"]["detail"]


def test_check_no_proxy_listener() -> None:
    status, found = checks(settings({"address": "127.0.0.1:8790"}))
    assert status == 1
    assert found["listener"]["status"] == "fail"
    assert 'trust = "proxy"' in found["listener"]["fix"]


def test_check_broken_listener() -> None:
    status, found = checks(settings({"address": "nowhere"}))
    assert status == 1
    assert "orberad doctor --exposure" in found["listener"]["detail"]


def test_check_missing_identity_header_prints_exact_line() -> None:
    status, text = run(settings({**UNIX}), "check")
    assert status == 1
    assert '      identity_headers = ["remote-user", "remote-email"]\n' in text


def test_check_another_proxy_listener_need_not_pass_the_header() -> None:
    data = settings()
    tunnel = {**TCP, "identity_headers": ["cf-access-jwt-assertion"]}
    data["web"]["listen"].append(tunnel)
    status, found = checks(data)
    assert (status, found["headers"]["status"]) == (0, "ok")
    assert "127.0.0.1:8792" not in found["headers"]["detail"]
    data["web"]["listen"] = [tunnel]
    assert checks(data)[1]["headers"]["status"] == "fail"


def test_check_missing_label_header_warns() -> None:
    status, found = checks(settings({**UNIX, "identity_headers": ["remote-user"]}))
    assert status == 0
    assert found["headers"]["status"] == "warn"


def test_check_needs_public_url() -> None:
    data = settings()
    del data["web"]["public_url"]
    status, found = checks(data)
    assert status == 1
    assert found["public_url"]["status"] == "fail"


def test_check_unix_socket_warns() -> None:
    status, found = checks(settings())
    assert status == 0
    assert found["socket"]["status"] == "warn"
    assert "any user" in found["socket"]["detail"]


def test_check_tcp_proxy_ok() -> None:
    status, found = checks(settings({**TCP, "identity_headers": HEADERS}))
    assert status == 0
    assert found["socket"]["status"] == "ok"


def test_check_confirm_off_warns() -> None:
    for value, words in ((False, "without your confirmation"), ("no", "core treats it as true")):
        data = settings(login={"login-proxy": {"confirm_new_machines": value}})
        _, found = checks(data)
        assert found["machines"]["status"] == "warn"
        assert words in found["machines"]["detail"]


def test_check_confirm_on_is_ok() -> None:
    for data in (settings(), settings(login={"login-proxy": {"confirm_new_machines": True}})):
        assert checks(data)[1]["machines"]["status"] == "ok"


def test_check_json_shape() -> None:
    status, text = run(settings(), "check", "--json")
    data = json.loads(text)
    assert status == 0 and data["ok"] is True
    ids = ["config", "listener", "headers", "public_url", "socket", "machines", "identity"]
    assert [item["id"] for item in data["checks"]] == ids
    assert all(set(item) == {"id", "status", "detail", "fix"} for item in data["checks"])
    assert data["checks"][-1]["status"] == "warn"
    Identities(Paths.from_env()).add("login-proxy", "alice", by="cli")
    assert checks(settings())[1]["identity"]["status"] == "ok"


def test_check_leads_a_new_owner_through() -> None:
    identities = Identities(Paths.from_env())
    text = run(settings(), "check")[1]
    assert "      orberad web login add identity login-proxy YOUR-USER-AT-THE-PROXY\n" in text
    assert "      orberad web login try login-proxy\n      orberad login-proxy seen\n" in text
    identities.add("login-proxy", "alice", by="cli")
    assert checks(settings())[1]["identity"]["status"] == "ok"


@pytest.mark.parametrize("others", [(), ("alice",)])
def test_check_wants_an_old_helper_entry_gone(others) -> None:
    assert not SUBJECT_RE.fullmatch(HELPER)  # it can never sign in
    for subject in (HELPER, *others):
        Identities(Paths.from_env()).add("login-proxy", subject, by="cli")
    found = checks(settings())[1]["identity"]
    remove = "orberad web login remove identity login-proxy 'first sign-in'"
    # the helper alone may be all that lets the server start, so it goes last
    fix = remove if others else f"orberad login-proxy seen\n{remove}"
    assert (found["status"], found["fix"]) == ("warn", fix)


def test_seen_text_and_json() -> None:
    assert run(settings(), "seen")[1] == "Nobody has signed in through Authelia yet.\n"
    path = Paths.from_env().plugin_state_dir / "login-proxy" / "seen.json"
    Seen(JsonStore(path)).note("alice", "alice@example.com", "192.0.2.7")
    status, text = run(settings(), "seen")
    lines = text.splitlines()
    assert status == 0
    assert lines[0].startswith("Signed in at Authelia lately, newest first.")
    assert lines[1].endswith("  alice@example.com  from 192.0.2.7")
    command = "orberad web login add identity login-proxy alice --label alice@example.com"
    assert lines[2] == f"  {command}"
    rows = json.loads(run(settings(), "seen", "--json")[1])["seen"]
    assert rows[0]["command"] == command
    assert set(rows[0]) == {"subject", "label", "at", "client", "command"}
