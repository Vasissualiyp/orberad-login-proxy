"""A tiny HTTP proxy from loopback TCP to the server's unix socket: what Caddy would do, minus
the sign-in.

    python tests/fakeproxy.py --port 8791 --socket PATH --set remote-user=alice
"""

from __future__ import annotations

import argparse
import contextlib
import socket
import threading

HEAD_MAX = 65536
ALWAYS = ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip")
ALWAYS += ("connection", "keep-alive", "proxy-connection")


def _pump(source: socket.socket, target: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            target.sendall(data)
    for side in (source, target):
        with contextlib.suppress(OSError):
            side.shutdown(socket.SHUT_RDWR)


class FakeProxy:
    def __init__(
        self,
        socket_path: str,
        *,
        port: int = 0,
        set_headers: dict[str, str] | None = None,
        strip: tuple[str, ...] = (),
    ) -> None:
        self.socket_path = socket_path
        self.set_headers = dict(set_headers or {})  # may be changed between requests
        self.strip = tuple(name.lower() for name in strip)
        self._server = socket.create_server(("127.0.0.1", port))
        self.port: int = self._server.getsockname()[1]
        self._open: set[socket.socket] = set()

    def start(self) -> FakeProxy:
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def stop(self) -> None:
        for side in (self._server, *list(self._open)):
            with contextlib.suppress(OSError):
                side.shutdown(socket.SHUT_RDWR)
            side.close()

    def __enter__(self) -> FakeProxy:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _accept(self) -> None:
        while True:
            try:
                client, address = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client, address[0]), daemon=True).start()

    def rewrite(self, head: bytes, address: str) -> bytes:
        first, *lines = head.split(b"\r\n")
        dropped = {*ALWAYS, *self.strip, *(name.lower() for name in self.set_headers)}
        kept = [first]
        for line in lines:
            if line and line.partition(b":")[0].decode("latin-1").lower() not in dropped:
                kept.append(line)
        added = {**self.set_headers, "X-Forwarded-For": address, "Connection": "close"}
        kept += [f"{name}: {value}".encode("latin-1") for name, value in added.items()]
        return b"\r\n".join(kept) + b"\r\n\r\n"

    def _serve(self, client: socket.socket, address: str) -> None:
        server = socket.socket(socket.AF_UNIX)
        self._open |= {client, server}
        with client, server, contextlib.suppress(OSError):
            data = b""
            while b"\r\n\r\n" not in data:
                part = client.recv(65536)
                if not part or len(data) + len(part) > HEAD_MAX:
                    return
                data += part
            head, _, body = data.partition(b"\r\n\r\n")
            server.connect(self.socket_path)
            server.sendall(self.rewrite(head, address) + body)
            up = threading.Thread(target=_pump, args=(client, server), daemon=True)
            up.start()
            _pump(server, client)
            up.join(5)
        self._open -= {client, server}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8791)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--set", action="append", default=[], metavar="NAME=VALUE")
    parser.add_argument("--strip", action="append", default=[], metavar="NAME")
    args = parser.parse_args()
    headers = dict(item.split("=", 1) for item in args.set)
    FakeProxy(args.socket, port=args.port, set_headers=headers, strip=tuple(args.strip)).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
