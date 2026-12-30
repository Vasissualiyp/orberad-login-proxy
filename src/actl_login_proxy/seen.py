"""The last users the proxy named, so that the owner can list their own."""

from __future__ import annotations

import logging
import shlex
from collections.abc import Mapping
from typing import Any

from agentctl_core.auth import clean_name
from agentctl_core.kernel.clock import Clock, SystemClock, iso, parse
from agentctl_core.kernel.store import JsonStore

MAX_ROWS = 10
QUIET_S = 60.0


class Seen:
    def __init__(self, store: JsonStore, *, clock: Clock | None = None) -> None:
        self._store = store
        self._clock = clock or SystemClock()

    def note(self, subject: str, label: str, client: str) -> None:
        """Never raises: noting must not stop a sign-in."""
        try:
            self._store.update(lambda data: self._with(data, subject, label, client))
        except Exception as error:
            logging.getLogger("actl.login-proxy").warning(
                "cannot note who signed in: %s", type(error).__name__
            )

    def _with(
        self, data: dict[str, Any], subject: str, label: str, client: str
    ) -> dict[str, Any] | None:
        now = self._clock.now()
        rows = data.get("items", [])
        for row in rows:
            if row["subject"] == subject and 0 <= now - parse(row["at"]) < QUIET_S:
                return None
        row = {
            "subject": subject,
            "label": clean_name(label),
            "at": iso(now),
            "client": clean_name(client, 64),
        }
        others = [old for old in rows if old["subject"] != subject]
        return {**data, "items": [row, *others][:MAX_ROWS]}

    def rows(self) -> list[dict[str, str]]:
        """Newest first."""
        return list(self._store.read().get("items", []))


def add_command(provider: str, row: Mapping[str, str]) -> str:
    command = f"actl web login add identity {provider} {shlex.quote(row['subject'])}"
    if row.get("label"):
        command += f" --label {shlex.quote(row['label'])}"
    return command
