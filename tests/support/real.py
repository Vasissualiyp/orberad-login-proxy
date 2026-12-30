"""A real server with the plugin installed, a unix socket with trust "proxy" beside its loopback
listener, and the person at the keyboard."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import socket
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from orberad.kernel.paths import Paths
from orberad.testing.plugins import home_with
from orberad.testing.web import (
    PERSON,
    SESSION_COOKIE,
    HttpSession,
    Reply,
    ServerProcess,
    free_port,
)

ROOT = Path(__file__).resolve().parent.parent.parent
NETGUARD = "tests.support.netguard:CONTRIBUTOR"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Firefox/120.0"
CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
HEADERS = ("remote-user", "remote-email")
AUTHELIA = 'preset = "authelia"'
VERIFY = "/login/login-proxy/verify"


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Site:
    """One installation: its own ORBERAD_HOME, a loopback port and a socket for the proxy."""

    def __init__(self, base: Path, short_dir: str, *, trees: tuple[Path, ...] = (ROOT,)) -> None:
        self.port, self.pport = free_port(), free_port()  # pport is the proxy's
        self.socket = f"{short_dir}/proxy.sock"
        self.url = f"http://localhost:{self.port}"  # the loopback listener, no trust
        self.public_url = f"http://localhost:{self.pport}"
        self.home = home_with(list(trees), base / "home")
        self.paths = Paths.from_env({"ORBERAD_HOME": str(self.home)})
        self.server: ServerProcess | None = None
        others = os.environ.get("PYTHONPATH", "").split(os.pathsep)
        # Only the guard: the plugins come through [plugins] paths, as installed ones.
        path = [str(ROOT), *(p for p in others if p and Path(p).name != "src")]
        self.env = {
            "ORBERAD_HOME": str(self.home),
            "ORBERAD_CONTRIB": NETGUARD,
            "PYTHONPATH": os.pathsep.join(path),
        }

    def configure(
        self,
        section: str | None = AUTHELIA,
        *,
        headers: tuple[str, ...] = HEADERS,
        confirm: bool | None = None,
        public_url: str | None = None,
        more: str = "",
    ) -> Site:
        """Write config.toml. `section` is the body of the plugin's table, None for no table;
        `more` is further TOML, such as another listener or another plugin's table."""
        if public_url is not None:
            self.public_url = public_url
        text = [
            "[web]",
            f'public_url = "{self.public_url}"',
            "[[web.listen]]",
            f'address = "127.0.0.1:{self.port}"',
            "[[web.listen]]",
            f'address = "unix:{self.socket}"',
            'trust = "proxy"',
            f"identity_headers = {json.dumps(list(headers))}",
        ]
        if section is not None:
            text += ["[plugins.login-proxy]", section]
        if confirm is not None:
            text += ["[login.login-proxy]", f"confirm_new_machines = {str(confirm).lower()}"]
        self.paths.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.paths.config_file.write_text("\n".join([*text, more, ""]), encoding="utf-8")
        return self

    # -- processes

    def start(self, *args: str) -> Site:
        self.server = ServerProcess(*args, env=self.env, port=self.port)
        return self

    def stop(self) -> None:
        if self.server:
            self.server.stop()
            self.server = None

    def __enter__(self) -> Site:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _run(self, args: tuple[str, ...]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-P", "-c", PERSON, *args],
            env={**os.environ, **self.env},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def orberad(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        """A command as the person at the host runs it."""
        done = self._run(args)
        if check and done.returncode != 0:
            raise AssertionError(
                f"orberad {args} said {done.returncode}: {done.stderr}{done.stdout}"
            )
        return done

    def refuses_to_start(self) -> str:
        """What the server says when it will not start."""
        done = self._run(("web", "serve", "--json", "--port", str(self.port)))
        assert done.returncode != 0, done.stdout
        return done.stderr

    def list_owner(self, subject: str = "alice", provider: str = "login-proxy") -> None:
        self.orberad("web", "login", "add", "identity", provider, subject)

    def audit(self) -> list[dict]:
        path = self.paths.auth_dir / "audit.jsonl"
        lines = path.read_text().splitlines() if path.exists() else []
        return [json.loads(line) for line in lines]

    # -- requests

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        headers: Mapping[str, str] | None = None,
        agent: str = FIREFOX,
        cookie: str = "",
        port: int = 0,
        timeout: float = 30,
    ) -> Reply:
        """What a browser behind a proxy would send, over the socket or over `port`."""
        sent = {
            "Host": urlsplit(self.public_url).netloc,
            "Origin": self.public_url,
            "X-Forwarded-For": "192.0.2.7",
            "User-Agent": agent,
            "Content-Type": "application/json",
            **({"Cookie": cookie} if cookie else {}),
            **(headers or {}),
        }
        if port:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        else:
            connection = _UnixConnection(self.socket, timeout)
        try:
            data = None if body is None else json.dumps(body).encode()
            connection.request(method, path, body=data, headers=sent)
            found = connection.getresponse()
            replied = {k.lower(): v for k, v in found.getheaders()}
            cookies = found.headers.get_all("set-cookie") or []
            return Reply(found.status, replied, found.read(), cookies)
        finally:
            connection.close()

    def sign_in(
        self,
        user: str | None = "alice",
        *,
        agent: str = FIREFOX,
        headers: Mapping[str, str] | None = None,
        port: int = 0,
    ) -> Reply:
        sent = {} if user is None else {"Remote-User": user}
        sent.update(headers or {})
        return self.request("POST", VERIFY, {}, headers=sent, agent=agent, port=port)

    def raw(self, lines: list[str], *, body: str = "{}", port: int = 0) -> bytes:
        """A sign-in request written by hand with these header lines; all that comes back."""
        head = [
            f"POST {VERIFY} HTTP/1.1",
            f"Host: {urlsplit(self.public_url).netloc}",
            f"Origin: {self.public_url}",
            "X-Forwarded-For: 192.0.2.7",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
            "Connection: close",
            *lines,
        ]
        received = b""
        with socket.socket(socket.AF_INET if port else socket.AF_UNIX) as sock:
            sock.settimeout(10)
            sock.connect(("127.0.0.1", port) if port else self.socket)
            sock.sendall(("\r\n".join(head) + "\r\n\r\n" + body).encode("latin-1"))
            with contextlib.suppress(ConnectionResetError):
                while part := sock.recv(65536):
                    received += part
        return received

    def browser(self) -> HttpSession:
        return HttpSession(self.url + "/")


def cookie_of(reply: Reply) -> str:
    """The session cookie of an answer, or ""."""
    lines = (line.partition(";")[0] for line in reply.cookies)
    return next((c for c in lines if SESSION_COOKIE.fullmatch(c)), "")


def keep_cookie(session: HttpSession, reply: Reply) -> None:
    if cookie := cookie_of(reply):
        session.cookie, session.token = cookie, cookie.partition("=")[2]


def device_of(site: Site, reply: Reply) -> dict:
    """The device that a successful sign-in made."""
    cookie = cookie_of(reply)
    assert cookie, reply.body
    found = site.request("GET", "/api/session", cookie=cookie)
    assert found.status == 200, found.body
    return found.json()["device"]


def refused(reply: Reply) -> None:
    assert reply.status == 403 and not cookie_of(reply), (reply.status, reply.body)


def pair_in(site: Site) -> HttpSession:
    """The local way: `orberad web pair` in a terminal, the code given to the login page."""
    code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
    session = site.browser()
    reply = session.post("/login/pair", {"code": code, "name": "test"})
    assert reply.status == 200, reply.body
    keep_cookie(session, reply)
    return session
