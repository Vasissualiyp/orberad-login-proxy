"""Test isolation comes from core; here is what this plugin adds for its child processes."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# For the side-by-side tests: a clone beside this one, or the tree the variable names.
OIDC = Path(
    os.environ.get("ORBERAD_LOGIN_OIDC_TREE") or ROOT.parent / "orberad-login-oidc"
).expanduser()
sys.path.insert(0, str(ROOT))  # for tests.support

pytest_plugins = ["orberad.testing.isolation"]


@pytest.fixture(autouse=True, scope="session")
def _record_blocked():
    # Imported here: core's isolation module has to be registered as a pytest plugin first.
    from tests.support import netguard

    netguard.install()


@pytest.fixture
def short_dir() -> Iterator[str]:
    """For unix sockets: their paths must stay under 104 bytes."""
    directory = tempfile.mkdtemp(prefix="orberad-px-", dir="/tmp")
    yield directory
    shutil.rmtree(directory, ignore_errors=True)
