"""A stand-in for the sign-in server of a forward-auth proxy: whoever carries the cookie
`fakeauth=alice` is alice, with `fakeauth=nameless` the answer is 200 without saying who it is,
and everyone else gets 401, whatever the path.

    python tests/fakeauth.py --port 9091 [--authentik]
"""

from __future__ import annotations

import argparse
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# the names Authelia and Caddy use, and the ones oauth2-proxy answers with
PLAIN = {
    "Remote-User": "alice",
    "Remote-Email": "alice@example.com",
    "X-Auth-Request-User": "alice",
    "X-Auth-Request-Email": "alice@example.com",
}
AUTHENTIK = {"X-Authentik-Uid": "alice", "X-Authentik-Username": "alice"}


class FakeAuth:
    def __init__(self, *, port: int = 0, authentik: bool = False) -> None:
        answer = AUTHENTIK if authentik else PLAIN
        asked = self.asked = []  # the paths that were asked for

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                asked.append(self.path)
                cookie = SimpleCookie(self.headers.get("cookie", "")).get("fakeauth")
                who = cookie.value if cookie else ""
                self.send_response(200 if who in ("alice", "nameless") else 401)
                for name, value in answer.items() if who == "alice" else ():
                    self.send_header(name, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port: int = self._server.server_address[1]

    def __enter__(self) -> FakeAuth:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9091)
    parser.add_argument("--authentik", action="store_true")
    args = parser.parse_args()
    with FakeAuth(port=args.port, authentik=args.authentik):
        threading.Event().wait()


if __name__ == "__main__":
    main()
