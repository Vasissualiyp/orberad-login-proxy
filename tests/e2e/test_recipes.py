"""The recipes of the README with a real Caddy and nginx in front, on loopback only. Run inside
`nix shell nixpkgs#caddy nixpkgs#nginx`."""

from __future__ import annotations

import base64
import http.client
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from agentctl_core.testing.web import Reply
from tests.fakeauth import FakeAuth
from tests.support.real import HEADERS, Site, cookie_of, device_of

RECIPES = Path(__file__).resolve().parent.parent / "recipes"
PLAIN_PASSWORD = "a test password of alice"
AUTHENTIK = ("x-authentik-uid", "x-authentik-username")
OAUTH2 = ("x-user", "x-email")
FORGED = {
    "Remote-User": "bob",
    "Remote-Email": "bob@example.com",
    "X-User": "bob",
    "X-Email": "bob@example.com",
    "X-Authentik-Uid": "bob",
    "X-Authentik-Username": "bob",
}
# Other spellings of the same names, once each (a name sent twice is refused as such).
SPELLED = {
    "remote_user": "bob",
    "remote-email": "bob@example.com",
    "x_user": "bob",
    "X-EMAIL": "bob@example.com",
    "x-authentik-uid": "bob",
    "X_Authentik_Username": "bob",
}
README = RECIPES.parent.parent / "README.md"


def recipe(name: str, section: str, values: dict[str, object]) -> str:
    """The lines of one recipe, its placeholders filled in."""
    text = (RECIPES / name).read_text()
    found = text.partition(f"# recipe: {section}\n")[2].partition("# recipe: ")[0]
    assert found, section
    for key, value in values.items():
        found = found.replace("{" + key + "}", str(value))
    return found


def wait_for_port(port: int, process: subprocess.Popen) -> None:
    until = time.monotonic() + 20
    while time.monotonic() < until:
        assert process.poll() is None, "the proxy ended"
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("the proxy does not listen")


@contextmanager
def running(command: list[str], port: int, log: Path):
    with log.open("w") as out, subprocess.Popen(command, stdout=out, stderr=out) as process:
        try:
            wait_for_port(port, process)
            yield
        except Exception:
            print(log.read_text())
            raise
        finally:
            process.terminate()


def caddy(tmp_path: Path, section: str, site: Site, auth_port: int):
    values = {"SOCKET": site.socket, "AUTH_PORT": auth_port}
    if "{HASH}" in recipe("Caddyfile", section, {}):
        command = ["caddy", "hash-password", "--plaintext", PLAIN_PASSWORD]
        values["HASH"] = subprocess.run(
            command, capture_output=True, text=True, check=True
        ).stdout.strip()
    config = tmp_path / "Caddyfile"
    config.write_text(
        "{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n}\n"
        f"http://localhost:{site.pport} {{\n\tbind 127.0.0.1\n"
        f"{recipe('Caddyfile', section, values)}}}\n"
    )
    command = ["caddy", "run", "--config", str(config), "--adapter", "caddyfile"]
    return running(command, site.pport, tmp_path / "caddy.log")


def nginx(tmp_path: Path, section: str, site: Site, auth_port: int):
    prefix = tmp_path / "nginx"
    prefix.mkdir()
    body = recipe("nginx.conf", section, {"SOCKET": site.socket, "AUTH_PORT": auth_port})
    temp = "".join(
        f"  {kind}_temp_path {prefix}/{kind};\n"
        for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config = prefix / "nginx.conf"
    config.write_text(
        f"daemon off;\npid {prefix}/nginx.pid;\nerror_log {prefix}/error.log;\n"
        f"events {{}}\nhttp {{\n  access_log off;\n{temp}"
        f"  server {{\n    listen 127.0.0.1:{site.pport};\n{body}  }}\n}}\n"
    )
    command = ["nginx", "-p", str(prefix), "-c", str(config), "-e", str(prefix / "error.log")]
    return running(command, site.pport, tmp_path / "nginx.log")


def through(site: Site, cookie: str = "", headers: dict[str, str] = FORGED, **basic):
    """A sign-in through the real proxy, as a browser with forged headers would send it."""
    sent = {
        "Host": f"localhost:{site.pport}",
        "Origin": site.public_url,
        "Content-Type": "application/json",
        **headers,
        **({"Cookie": cookie} if cookie else {}),
        **basic,
    }
    connection = http.client.HTTPConnection("127.0.0.1", site.pport, timeout=20)
    try:
        connection.request("POST", "/login/login-proxy/verify", body=b"{}", headers=sent)
        found = connection.getresponse()
        cookies = found.headers.get_all("set-cookie") or []
        replied = {k.lower(): v for k, v in found.getheaders()}
        return Reply(found.status, replied, found.read(), cookies)
    finally:
        connection.close()


@pytest.fixture
def site(tmp_path, short_dir):
    with Site(tmp_path, short_dir) as made:
        yield made


def started(site: Site, preset: str, headers: tuple[str, ...]) -> Site:
    """Both alice and bob are listed, so that a forged name that got through would show."""
    site.configure(f'preset = "{preset}"', headers=headers, confirm=False)
    site.list_owner("alice")
    site.list_owner("bob")
    return site.start()


def server_never_saw_anyone(site: Site) -> None:
    assert not [line for line in site.audit() if line["action"] == "login"]


def forward_auth(site: Site, refusal: int, user: str = "alice") -> None:
    for forged in (FORGED, SPELLED):
        reply = through(site, headers=forged)
        assert reply.status == refusal and not cookie_of(reply), (reply.status, reply.body)
    server_never_saw_anyone(site)
    # the sign-in server says yes but names nobody: the client's names must not stand in
    for forged in (FORGED, SPELLED):
        reply = through(site, "fakeauth=nameless", forged)
        assert reply.status == 403 and not cookie_of(reply), (reply.status, reply.body)
    reply = through(site, "fakeauth=alice")
    assert reply.status == 200, (reply.status, reply.body)
    assert device_of(site, reply)["subject"] == user


@pytest.mark.parametrize(
    ("section", "headers"),
    [("basic_auth", ("remote-user",)), ("authelia", HEADERS), ("authentik", AUTHENTIK)],
)
def test_caddy_recipes_delete_what_the_client_sent(section, headers):
    """Current Caddy also does this by itself, so no request can show that the lines are there."""
    lines = [line.strip().lower() for line in recipe("Caddyfile", section, {}).splitlines()]
    signs_in = next(i for i, x in enumerate(lines) if x.startswith(("basic_auth", "forward_auth")))
    for name in headers:
        assert lines.index(f"request_header -{name}") < signs_in


@pytest.mark.parametrize(
    ("name", "section", "port"),
    [
        ("Caddyfile", "basic_auth", 0),
        ("Caddyfile", "authelia", 9091),
        ("Caddyfile", "authentik", 9000),
        ("nginx.conf", "oauth2-proxy", 4180),
        ("nginx.conf", "authelia", 9091),
    ],
)
def test_the_readme_shows_the_recipes_that_were_tested(name, section, port):
    values = {
        "SOCKET": "/home/alice/.local/state/agentctl-core/run/proxy.sock",
        "AUTH_PORT": port,
        "HASH": "HASH_FROM_caddy_hash-password",
    }
    assert recipe(name, section, values).strip("\n") in README.read_text()


needs_caddy = pytest.mark.skipif(not shutil.which("caddy"), reason="caddy is not on PATH")
needs_nginx = pytest.mark.skipif(not shutil.which("nginx"), reason="nginx is not on PATH")


@needs_caddy
@pytest.mark.parametrize(("section", "headers"), [("authelia", HEADERS), ("authentik", AUTHENTIK)])
def test_caddy_forward_auth_recipe(site, tmp_path, section, headers):
    started(site, section, headers)
    fake = FakeAuth(authentik=section == "authentik")
    with fake as auth, caddy(tmp_path, section, site, auth.port):
        forward_auth(site, 401)


@needs_caddy
def test_caddy_basic_auth_recipe(site, tmp_path):
    started(site, "caddy", ("remote-user",))
    with caddy(tmp_path, "basic_auth", site, 0):
        reply = through(site)
        assert reply.status == 401 and not cookie_of(reply)
        server_never_saw_anyone(site)
        word = base64.b64encode(f"alice:{PLAIN_PASSWORD}".encode()).decode()
        reply = through(site, Authorization=f"Basic {word}")
        assert reply.status == 200, (reply.status, reply.body)
        assert device_of(site, reply)["subject"] == "alice"


@needs_nginx
@pytest.mark.parametrize(
    ("section", "preset", "headers", "refusal"),
    [("oauth2-proxy", "oauth2-proxy", OAUTH2, 401), ("authelia", "authelia", HEADERS, 302)],
)
def test_nginx_auth_request_recipe(site, tmp_path, section, preset, headers, refusal):
    started(site, preset, headers)
    with FakeAuth() as auth, nginx(tmp_path, section, site, auth.port):
        forward_auth(site, refusal)
