"""What stays shut and what stays open, on a real server without the fixture backend."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from orberad.auth import totp
from orberad.auth.identities import Identities
from orberad.testing.web import PERSON, free_port
from tests.conftest import OIDC
from tests.support.real import (
    AUTHELIA,
    HEADERS,
    ROOT,
    VERIFY,
    Site,
    cookie_of,
    device_of,
    keep_cookie,
    pair_in,
    refused,
)

PUBLIC = "https://agents.example.com"
PASSWORD = "correct horse battery staple 9"
SECRET = "proxy-secret-for-tests-0123456789abcdef"


@pytest.fixture
def site(tmp_path, short_dir):
    with Site(tmp_path, short_dir) as made:
        yield made


def raising_tree(base: Path) -> Path:
    """This plugin, failing after it has contributed everything."""
    tree = base / "raising"
    shutil.copytree(ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("plugin.toml", "LICENSE"):
        shutil.copy(ROOT / name, tree / name)
    init = tree / "src" / "orberad_login_proxy" / "__init__.py"
    text = init.read_text().replace("contributor = Plugin()", "")
    init.write_text(
        text + "class Raising(Plugin):\n"
        "    def register(self, api):\n"
        "        super().register(api)\n"
        '        raise RuntimeError("broken on purpose")\n\n\n'
        "contributor = Raising()\n"
    )
    return tree


# -- the broken states: (the plugin's table, the headers the listener passes on)

STATES = {
    "empty-section": (None, HEADERS),
    "no-user-header": ('label = "Door"', HEADERS),
    "wrong-type": ("preset = 5", HEADERS),
    "unknown-preset": ('preset = "other"', HEADERS),
    "unknown-key": (AUTHELIA + '\ninsecure = "yes"', HEADERS),
    "header-the-server-drops": ('user_header = "x-forwarded-user"', HEADERS),
    "header-not-passed": (AUTHELIA, ()),
    "register-raises": (AUTHELIA, HEADERS),
}


def shut(site: Site) -> None:
    """Nothing the plugin offers ends in a session."""
    proxied = {"Remote-User": "alice"}
    begun = site.request("POST", "/login/login-proxy/begin", {}, headers=proxied)
    assert not cookie_of(begun)
    for body in ({}, {"purpose": "login"}, {"purpose": "step_up"}):
        reply = site.request("POST", VERIFY, body, headers=proxied)
        assert reply.status in (403, 404), (reply.status, reply.body)
        assert not cookie_of(reply)
    assert site.request("GET", "/api/session", headers=proxied).status == 401


@pytest.mark.parametrize("state", STATES)
def test_fail_closed_and_the_local_way_stays(tmp_path, short_dir, state):
    trees = (raising_tree(tmp_path),) if state == "register-raises" else (ROOT,)
    section, headers = STATES[state]
    with Site(tmp_path, short_dir, trees=trees) as site:
        site.configure(section, headers=headers, confirm=False)
        # Listed, so that nothing but the broken state stands in the way. Written directly:
        # the command refuses to list for a plugin that did not load.
        Identities(site.paths).add("login-proxy", "alice")
        site.start()
        shut(site)
        assert site.browser().get("/login").status == 200
        assert site.browser().get("/login/state").status == 200
        assert pair_in(site).get("/api/session").status == 200
        code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
        assert site.request("POST", "/login/pair", {"code": code}).status == 200
        listed = site.orberad("web", "login", "list", "--json").stdout
        assert "alice" in listed
        site.orberad("web", "login", "remove", "identity", "login-proxy", "alice")
        assert "alice" not in site.orberad("web", "login", "list", "--json").stdout


def test_requests_left_hanging_hold_up_nothing_else(site):
    site.configure(confirm=False).list_owner()
    site.start()
    held = []
    try:
        for _ in range(12):  # a proxy that begins requests and never finishes them
            sock = socket.socket(socket.AF_UNIX)
            sock.connect(site.socket)
            sock.sendall(f"POST {VERIFY} HTTP/1.1\r\nContent-Length: 9\r\n".encode())
            held.append(sock)
        code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
        for check in (
            lambda: site.browser().get("/login"),
            lambda: site.browser().get("/login/state"),
            site.sign_in,
            lambda: site.browser().post("/login/pair", {"code": code}),
        ):
            began = time.monotonic()
            assert check().status == 200
            assert time.monotonic() - began < 2.0
    finally:
        for sock in held:
            sock.close()


# -- who may say who the user is


def tcp_listener(site: Site, tmp_path: Path, *, peer="127.0.0.1", mode=0o600) -> tuple[int, str]:
    """A second proxy listener, on TCP; (its port, the TOML)."""
    port = free_port()
    secret = tmp_path / "proxy-secret"
    secret.write_text(SECRET + "\n")
    secret.chmod(mode)
    return port, "\n".join(
        [
            "[[web.listen]]",
            f'address = "127.0.0.1:{port}"',
            'trust = "proxy"',
            f'proxy_peers = ["{peer}"]',
            f'proxy_secret_file = "{secret}"',
            f"identity_headers = {json.dumps(list(HEADERS))}",
        ]
    )


RIGHT = {"X-Orberad-Proxy-Secret": SECRET}


@pytest.mark.parametrize("confirm", [False, True])
def test_the_header_counts_only_from_the_proven_proxy(site, tmp_path, confirm):
    port, listener = tcp_listener(site, tmp_path)
    site.configure(confirm=confirm, more=listener).list_owner()
    site.start()
    proven = site.sign_in(headers=RIGHT, port=port)
    if confirm:
        assert (proven.status, proven.json()["code"]) == (403, "new_machine"), proven.body
    else:
        assert device_of(site, proven)["subject"] == "alice"
    for headers in (
        {},
        {"X-Orberad-Proxy-Secret": "wrong"},
        {"X-Orberad-Proxy-Secret": SECRET[:-1]},
        {"X-Orberad-Proxy-Secret": ""},
    ):
        refused(site.sign_in(headers=headers, port=port))
    # the loopback listener without trust, with and without the secret
    refused(site.sign_in(port=site.port))
    refused(site.sign_in(headers=RIGHT, port=site.port))


def test_a_proxy_at_another_address_is_not_believed(site, tmp_path):
    port, listener = tcp_listener(site, tmp_path, peer="192.0.2.1")
    site.configure(confirm=False, more=listener).list_owner()
    site.start()
    refused(site.sign_in(headers=RIGHT, port=port))


@pytest.mark.parametrize("confirm", [False, True])
def test_a_user_named_twice_or_folded_never_signs_in(site, tmp_path, confirm):
    port, listener = tcp_listener(site, tmp_path)
    site.configure(confirm=confirm, more=listener).list_owner()
    site.start()
    secret = f"X-Orberad-Proxy-Secret: {SECRET}"
    for over, extra in ((0, []), (port, [secret])):
        for lines in (
            ["Remote-User: alice", "Remote-User: alice"],
            ["Remote-User: alice", "Remote-User: bob"],
            ["Remote-User: bob", "remote-user: alice"],
            ["Remote-User: alice, alice"],
            ["Remote-User: alice,bob"],
            ["Remote-User: alice", " bob"],
            ["Remote-User:", " alice", " bob"],
        ):
            answer = site.raw([*lines, *extra], port=over)
            assert answer.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403")), (lines, answer)
            assert b"set-cookie" not in answer.lower()
    twice = site.raw(["Remote-User: alice", secret, secret], port=port)
    assert twice.startswith(b"HTTP/1.1 400"), twice
    assert b"set-cookie" not in twice.lower()


def test_only_the_configured_header_names_the_user(site):
    """Other spellings and other presets' headers, even ones the listener passes on, name nobody."""
    passed = (*HEADERS, "x-user", "x-authentik-uid")
    site.configure(confirm=False, headers=passed).list_owner()
    site.start()
    for lines in (
        ["Remote_User: alice"],
        ["remote_user: alice"],
        ["X-User: alice"],
        ["X-Authentik-Uid: alice"],
        ["Remote-Email: alice"],
        ["Remote-User: alice\u00a0"],
        ["Remote-User: al\tice"],
    ):
        answer = site.raw(lines)
        assert answer.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403")), (lines, answer)
        assert b"set-cookie: orberad_" not in answer.lower()
    assert site.raw(["REMOTE-USER: alice"]).startswith(b"HTTP/1.1 200")


@pytest.mark.parametrize("mode", [0o000, 0o644])
def test_a_proxy_secret_others_can_read_stops_the_server(site, tmp_path, mode):
    """The secret belongs to the listener, which the base checks: nothing is served at all."""
    _, listener = tcp_listener(site, tmp_path, mode=mode)
    site.configure(confirm=False, more=listener).list_owner()
    assert "proxy_secret_file" in site.refuses_to_start()
    assert "alice" in site.orberad("web", "login", "list", "--json").stdout
    site.orberad("web", "pair", "--json")


# -- settings are the config files' alone


def test_settings_cannot_be_changed_over_the_web(site):
    site.configure(confirm=False).list_owner()
    site.start()
    session = pair_in(site)
    schemas = session.get("/api/settings/schema").json()["schemas"]
    assert "login-proxy" not in {s["owner"] for s in schemas}
    assert session.get("/api/settings").status == 200
    values = {
        "preset": "oauth2-proxy",
        "user_header": "x-user",
        "label_header": "x-email",
        "label": "Evil",
    }
    for key, value in values.items():
        answer = session.post("/api/settings", {"owner": "login-proxy", "values": {key: value}})
        assert answer.status in (400, 404), (key, answer.status, answer.body)
    site.stop()
    saved = {"v": 1, "rev": 1, "items": {"login-proxy": values}}
    (site.paths.state_dir / "settings.json").write_text(json.dumps(saved))
    site.start()
    state = site.request("GET", "/login/state", headers={"Remote-User": "alice"}).json()
    methods = {m["id"]: m for m in state["methods"]}
    assert methods["login-proxy"]["label"] == "Authelia" and methods["login-proxy"]["ok"]
    assert device_of(site, site.sign_in())["subject"] == "alice"


# -- a public server


@pytest.mark.parametrize(
    "state", ["empty-section", "wrong-type", "header-not-passed", "register-raises"]
)
def test_a_public_server_with_only_this_broken_method_does_not_start(tmp_path, short_dir, state):
    """The listed user counts for nothing while the settings cannot work."""
    trees = (raising_tree(tmp_path),) if state == "register-raises" else (ROOT,)
    section, headers = STATES[state]
    with Site(tmp_path, short_dir, trees=trees) as site:
        site.configure(section, headers=headers, public_url=PUBLIC, confirm=False)
        Identities(site.paths).add("login-proxy", "alice")
        assert "No sign-in method fits" in site.refuses_to_start()


# -- side by side


@pytest.fixture
def idp(tmp_path):
    """The stand-in provider of the OpenID Connect plugin, from its checkout."""
    if not (OIDC / "tests" / "fakeidp.py").is_file():
        pytest.skip(
            f"needs the source of the login-oidc plugin at {OIDC}: clone it there or set"
            " ORBERAD_LOGIN_OIDC_TREE (README, Development)"
        )
    import tests.support

    tests.support.__path__.append(str(OIDC / "tests" / "support"))  # its keys and TLS server
    spec = importlib.util.spec_from_file_location("oidc_fakeidp", OIDC / "tests" / "fakeidp.py")
    module = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with module.FakeIdp(tmp_path / "idp") as running:
        running.browse = module.browse
        yield running


@pytest.fixture
def both(idp, tmp_path, short_dir):
    """A server with this plugin and login-oidc. Its public address is the loopback listener's,
    where the provider sends browsers back; the proxy's socket answers to the same name."""
    with Site(tmp_path, short_dir, trees=(ROOT, OIDC)) as site:
        idp.redirect_uris.append(f"{site.url}/login/login-oidc/callback")
        site.idp = idp
        site.configure(public_url=site.url, confirm=False, more=idp.section())
        yield site


def oidc_answer(site, session) -> dict:
    """Begin, visit the provider, return the body the callback page would post."""
    started = session.post("/login/login-oidc/begin", {"purpose": "login"})
    assert started.status == 200, started.body
    back = site.idp.browse(started.json()["redirect"], site.idp.ca_file)
    return {"purpose": "login", **back}


def oidc_in(site, headers=None):
    session = site.browser()
    body = oidc_answer(site, session)
    reply = session.post("/login/login-oidc/verify", body, headers=headers)
    keep_cookie(session, reply)
    return reply, session


def set_password(site):
    """`orberad web login add password --totp`, answering as a person would."""
    command = ["web", "login", "add", "password", "--totp", "--password-stdin"]
    with subprocess.Popen(
        [sys.executable, "-P", "-u", "-c", PERSON, *command],
        env={**os.environ, **site.env},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        process.stdin.write(PASSWORD + "\n")
        process.stdin.flush()
        secret = None
        for line in process.stdout:
            if found := re.search(r"type the secret: ([A-Z2-7 ]+)", line):
                secret = found[1].replace(" ", "")
                break
        assert secret, "no authenticator secret was shown"
        step = int(time.time() // 30)
        process.communicate(totp.at(secret, step) + "\n", timeout=60)
        assert process.returncode == 0
    return secret, step


def password_in(site, secret, step, password=PASSWORD, *, otp=True, **body):
    """Through the proxy's socket, from the same client as the proxy sign-ins."""
    body = {"purpose": "login", "password": password, **body}
    if otp:
        body["otp"] = totp.at(secret, step + 1)
    return site.request("POST", "/login/password/verify", body)


def session_of(site, reply) -> int:
    return site.request("GET", "/api/session", cookie=cookie_of(reply)).status


def test_an_identity_of_one_method_never_signs_in_through_another(both):
    others = Identities(both.paths)
    for provider in ("password", "login-oidc", "login-cloudflare", "tailscale", "passkey"):
        others.add(provider, "alice")
    others.add("login-proxy", "owner")  # the subject the password signs in as
    others.add("login-proxy", f"{both.idp.issuer} alice")
    secret, step = set_password(both)
    others.remove("password", "owner")
    both.start()
    refused(both.sign_in("alice"))
    reply, session = oidc_in(both)
    assert reply.status == 403 and not session.cookie
    refused(password_in(both, secret, step))


def test_answers_and_failures_of_one_method_do_not_touch_another(both):
    both.list_owner()
    both.list_owner(f"{both.idp.issuer} alice", "login-oidc")
    secret, step = set_password(both)
    both.start()
    waiting = both.browser()
    callback = oidc_answer(both, waiting)
    # its state and code mean nothing to the other two
    refused(both.request("POST", VERIFY, callback))
    reply = waiting.post("/login/password/verify", callback)
    assert reply.status == 403 and not reply.cookies
    reply = waiting.post("/login/login-oidc/verify", callback)
    assert reply.status == 200, reply.body
    for _ in range(12):
        refused(both.sign_in("mallory"))
    assert password_in(both, secret, step).status == 200
    wrong = [password_in(both, secret, step, "wrong password").status for _ in range(8)]
    assert set(wrong) <= {403, 429} and wrong[-1] == 429  # the password is locked for a while
    assert both.sign_in().status == 200  # and the others are not
    assert oidc_in(both)[0].status == 200


@pytest.mark.parametrize("gone", ["login-proxy", "login-oidc", "password"])
def test_removing_one_method_leaves_the_others_signed_in(both, gone):
    subject = f"{both.idp.issuer} alice"
    both.list_owner()
    both.list_owner(subject, "login-oidc")
    secret, step = set_password(both)
    both.start()
    replies = {
        "login-proxy": both.sign_in(),
        "login-oidc": oidc_in(both)[0],
        "password": password_in(both, secret, step),
    }
    assert [r.status for r in replies.values()] == [200, 200, 200]
    who = {"login-proxy": "alice", "login-oidc": subject}
    args = ("password",) if gone == "password" else ("identity", gone, who[gone])
    both.orberad("web", "login", "remove", *args)
    for name, reply in replies.items():
        assert session_of(both, reply) == (401 if name == gone else 200), name


def test_revoking_a_proxy_device_leaves_the_others(both):
    both.list_owner()
    both.list_owner(f"{both.idp.issuer} alice", "login-oidc")
    both.start()
    proxied = both.sign_in()
    reply, by_oidc = oidc_in(both)
    assert reply.status == 200
    paired = pair_in(both)
    both.orberad("web", "revoke", device_of(both, proxied)["id"])
    assert session_of(both, proxied) == 401
    assert by_oidc.get("/api/session").status == 200
    assert paired.get("/api/session").status == 200
    refused(both.sign_in())


def test_a_broken_section_hides_no_other_method(both):
    both.configure("preset = 5", public_url=both.url, more=both.idp.section())
    both.list_owner()
    both.list_owner(f"{both.idp.issuer} alice", "login-oidc")
    secret, step = set_password(both)
    both.start()
    state = both.request("GET", "/login/state", headers={"Remote-User": "alice"}).json()
    methods = {m["id"]: m for m in state["methods"]}
    assert methods["password"]["ok"] and methods["pair"]["ok"] and methods["login-oidc"]["ok"]
    assert methods["login-proxy"]["ok"] is False
    assert password_in(both, secret, step).status == 200
    assert oidc_in(both)[0].status == 200


def test_proxy_headers_are_ignored_without_trust(both):
    both.list_owner()
    both.list_owner(f"{both.idp.issuer} alice", "login-oidc")
    both.start()
    headers = {"remote-user": "alice", "remote-email": "alice@example.com"}
    assert both.browser().get("/api/session", headers=headers).status == 401
    refused(both.browser().post(VERIFY, {}, headers=headers))
    reply, session = oidc_in(both, headers)
    assert reply.status == 200, reply.body
    assert session.get("/api/session").json()["device"]["method"] == "login-oidc"


@pytest.mark.parametrize("strong", [False, True])
def test_only_a_strong_proof_confirms_the_machine(both, strong):
    both.configure(public_url=both.url, more=both.idp.section())
    both.list_owner()
    secret, step = set_password(both)
    both.start()
    assert both.sign_in().json()["code"] == "new_machine"
    named = {"Remote-User": "alice"}
    body = {"purpose": "login", "password": PASSWORD, "confirm_machine": True}
    if strong:
        body["otp"] = totp.at(secret, step + 1)
    reply = both.request("POST", "/login/password/verify", body, headers=named)
    if strong:
        assert device_of(both, reply)["method"] == "login-proxy"
        assert both.sign_in().status == 200
    else:
        assert not cookie_of(reply) or device_of(both, reply)["method"] == "password"
        assert both.sign_in().json()["code"] == "new_machine"
