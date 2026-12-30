"""Core's network guard, for child processes too, with a record of what it refused.

Importing this module installs the guard, so naming CONTRIBUTOR in ACTL_CONTRIB puts it into
a server or command process before any request.
"""

from __future__ import annotations

import socket
from typing import Any

from agentctl_core.testing import isolation

BLOCKED: list[str] = []


def install() -> None:
    allowed = isolation._loopback
    if getattr(allowed, "records", False):
        return

    def recording(host: object) -> bool:
        if allowed(host):
            return True
        BLOCKED.append(str(host))
        return False

    recording.records = True
    isolation._loopback = recording  # every guard of core asks it
    socket.socket.connect = isolation._guard_connect
    socket.socket.connect_ex = isolation._guard_connect_ex
    socket.socket.sendto = isolation._guard_sendto
    socket.getaddrinfo = isolation._guard_getaddrinfo


class _Nothing:
    id = owner = "test-netguard"
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def register(self, api: Any) -> None:
        pass


CONTRIBUTOR = _Nothing()
install()
