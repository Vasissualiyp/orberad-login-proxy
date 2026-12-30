import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from agentctl_core import builtin
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel import config as core_config
from agentctl_core.kernel.boot import Booted, boot
from agentctl_core.kernel.paths import Paths
from agentctl_core.testing import plugins
from tests.support import netguard

from actl_login_proxy import Plugin

ROOT = Path(__file__).resolve().parents[2]
ENV = {"ACTL_CONTRIB": "actl_login_proxy:contributor"}
PYTHONPATH = os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")])
SECTION = {"plugins": {"login-proxy": {"preset": "authelia"}}}


def booted_with(data: dict, *, light: bool = False) -> Booted:
    cfg = core_config.Config(data)
    make = builtin.light_contributors if light else builtin.contributors
    return boot(
        make(config=cfg, env=ENV),
        paths=Paths.from_env(),
        config=cfg,
        disabled=builtin.disabled_owners(cfg),
    )


def entry(booted: Booted):
    (found,) = [e for e in booted.report if e.owner == "login-proxy"]
    return found


def provider(booted: Booted):
    return booted.points.get("core.login_providers", "login-proxy")


def proxied() -> LoginContext:
    return LoginContext(
        public_origin="https://agents.example.com",
        secure=True,
        rp_id="agents.example.com",
        listener="proxy",
        trust="proxy",
        client="192.0.2.7",
        headers={"remote-user": "alice"},
    )


def test_boots_with_core() -> None:
    booted = booted_with(SECTION)
    assert entry(booted).status == "ok", entry(booted).reason
    found = provider(booted)
    assert (found.kind, found.sso, found.label) == ("ambient", True, "Authelia")
    assert found.needs == frozenset({"listener:proxy"})
    assert found.available(proxied()).ok
    assert booted.points.get("core.cli", "login-proxy").inside_agent == "allow"


def test_light_boot() -> None:
    assert entry(booted_with(SECTION, light=True)).status == "ok"


def test_without_auth_package(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("agentctl_core.auth", "agentctl_core.auth.types"):
        monkeypatch.setitem(sys.modules, name, None)
    contributed: list = []
    api = SimpleNamespace(points=SimpleNamespace(contribute=lambda *a: contributed.append(a)))
    Plugin().register(api)
    assert contributed == []


def test_register_imports_nothing_heavy() -> None:
    script = """
import json, sys
from agentctl_core import builtin
from agentctl_core.kernel import config
from agentctl_core.kernel.boot import boot
from agentctl_core.kernel.paths import Paths
from agentctl_core.testing import plugins
cfg = config.Config({})
env = {"ACTL_CONTRIB": sys.argv[1]}
booted = boot(builtin.light_contributors(config=cfg, env=env), paths=Paths.from_env(), config=cfg)
assert all(e.status == "ok" for e in booted.report), booted.report
heavy = ("cryptography", "ssl", "urllib.request", "http.client", "subprocess", "socket")
print(json.dumps([name for name in heavy if name in sys.modules]))
"""

    def loaded(contrib: str) -> set[str]:
        found = subprocess.run(
            [sys.executable, "-P", "-c", script, contrib],
            env={**os.environ, "PYTHONPATH": PYTHONPATH},
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        return set(json.loads(found.stdout))

    assert loaded("actl_login_proxy:contributor") - loaded("") == set()


def test_settings_come_from_files_only() -> None:
    paths = Paths.from_env()
    paths.ensure()
    other = {"login-proxy": {"preset": "oauth2-proxy", "user_header": "x-user"}}
    (paths.state_dir / "settings.json").write_text(json.dumps({"items": other}))
    booted = booted_with(SECTION)
    assert provider(booted).label == "Authelia"
    assert provider(booted).verify(proxied(), {}).subject == "alice"
    off = provider(booted_with({}))
    assert off.available(proxied()).reason == "Not set up on this server."
    schemas = booted.points.items("core.settings")
    assert not [s for s in schemas if s.owner == "login-proxy"]


@pytest.mark.parametrize("section", [{"preset": 5}, {"nope": "x"}, "text", {"user_header": "X"}])
def test_broken_section_never_fails_boot(section: object) -> None:
    booted = booted_with({"plugins": {"login-proxy": section}})
    assert entry(booted).status == "ok", entry(booted).reason
    state = provider(booted).available(proxied())
    assert not state.ok
    assert "actl login-proxy check" in state.reason


def test_boot_writes_nothing() -> None:
    netguard.BLOCKED.clear()
    booted = booted_with(SECTION)
    assert entry(booted).status == "ok"
    directory = Paths.from_env().plugin_state_dir / "login-proxy"
    assert not directory.exists() or not any(directory.iterdir())
    assert netguard.BLOCKED == []


def test_manifest() -> None:
    manifest = tomllib.loads((ROOT / "plugin.toml").read_text())
    for key in ("manifest", "id", "name", "version", "description", "license"):
        assert manifest[key]
    assert manifest["id"] == "login-proxy"
    assert manifest["requires"]["core"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"])
    module = manifest["entry"]["python"].partition(":")[0]
    assert (ROOT / "src" / module / "__init__.py").is_file()
    packages = [p.name for p in (ROOT / "src").iterdir() if (p / "__init__.py").is_file()]
    assert packages == ["actl_login_proxy"]
    listed = subprocess.run(
        ["git", "ls-files", "-s"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert not [line for line in listed if line.startswith(("120000", "160000"))]
    assert not [line for line in listed if line.endswith(".pyc")]
    found = subprocess.run(
        [sys.executable, "-P", "-m", "agentctl_core", "plugin", "check", str(ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert found.returncode == 0, found.stdout + found.stderr


def test_contract_of_an_installed_tree() -> None:
    assert plugins.contract(ROOT) == []
