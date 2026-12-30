"""Proxy sign-in: Sign in as the user that a trusted reverse proxy names."""

from __future__ import annotations

from typing import Any


class Plugin:
    id = "login-proxy"
    owner = "login-proxy"
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def register(self, api: Any) -> None:
        try:
            import orberad.auth.types  # noqa: F401
        except ImportError:  # a machine that runs only the node has no sign-in
            return
        from orberad.kernel.contrib import CliCommand

        from orberad_login_proxy import config
        from orberad_login_proxy.provider import ProxyProvider
        from orberad_login_proxy.seen import Seen

        holder: list[config.Settings] = []
        api.on_ready(lambda booted: holder.append(config.from_config(booted.config)))
        seen = Seen(api.store("seen"), clock=api.clock)
        provider = ProxyProvider(lambda: holder[0] if holder else config.OFF, seen)
        api.points.contribute("core.login_providers", provider)
        help_text = "check and help sign-in by a reverse proxy"
        command = CliCommand("login-proxy", help_text, "orberad_login_proxy.cli:COMMAND")
        api.points.contribute("core.cli", command)


contributor = Plugin()
