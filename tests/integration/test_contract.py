import pytest
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.store import JsonStore
from agentctl_core.testing.login_contract import LoginProviderContract

from actl_login_proxy import config
from actl_login_proxy.provider import ProxyProvider
from actl_login_proxy.seen import Seen


def make(tmp_path) -> ProxyProvider:
    settings = config.parse({"preset": "authelia"})
    return ProxyProvider(lambda: settings, Seen(JsonStore(tmp_path / "seen.json")))


class TestProxyProvider(LoginProviderContract):
    """On a listener without trust. An ambient provider answers every request, so there is no
    login that works once."""

    @pytest.fixture
    def provider(self, tmp_path):
        return make(tmp_path)


class TestProxyProviderTrusted(LoginProviderContract):
    """Behind the proxy, but with no user named."""

    @pytest.fixture
    def ctx(self) -> LoginContext:
        return LoginContext(
            public_origin="http://localhost:8790",
            secure=True,
            rp_id="localhost",
            listener="default",
            trust="proxy",
            client="127.0.0.1",
            headers={},
        )

    @pytest.fixture
    def provider(self, tmp_path):
        return make(tmp_path)
