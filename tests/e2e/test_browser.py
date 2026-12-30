"""Sign-in as a person sees it, behind the fake proxy."""

from __future__ import annotations

import json
import shlex

import pytest
from orberad.testing.browser import (
    DESKTOP,
    PHONE,
    assert_clean,
    browser_page,
    watch_console,
)
from tests.fakeproxy import FakeProxy
from tests.support.real import Site

pytestmark = pytest.mark.e2e

LOOKS = [
    pytest.param(size, scheme, id=f"{name}-{scheme}")
    for name, size in (("desktop", DESKTOP), ("phone", PHONE))
    for scheme in ("light", "dark")
]
LIST_VIEW = (
    "if (!localStorage.getItem('orberad.view'))"
    " localStorage.setItem('orberad.view', JSON.stringify('list'))"
)


@pytest.fixture
def behind(tmp_path, short_dir):
    """(site, proxy) once started; `confirm` and the user are the test's."""
    made: list = []

    def start(user: str = "alice", *, confirm: bool = False, listed: bool = True):
        site = Site(tmp_path, short_dir)
        site.configure(confirm=confirm)
        if listed:
            site.list_owner()
        headers = {"remote-user": user, "remote-email": f"{user}@example.com"}
        proxy = FakeProxy(site.socket, port=site.pport, set_headers=headers)
        made.extend([proxy.start(), site])
        return site.start("--fixture")

    yield start
    for part in made:
        part.stop()


@pytest.fixture
def look(tmp_path, request, size, scheme):
    """(page, console watch, screenshot function) at one size and colour scheme."""

    def shot(page, name):
        path = tmp_path / f"{request.node.callspec.id}-{name}.png"
        page.screenshot(path=str(path))
        print(path)

    with browser_page(viewport=size, color_scheme=scheme) as page:
        page.add_init_script(LIST_VIEW)
        yield page, watch_console(page), lambda name: shot(page, name)


def method(page) -> str:
    return page.evaluate("fetch('/api/session').then((r) => r.json())")["device"]["method"]


def printed(site, command: str, starting: str) -> list[str]:
    """The `orberad` command that `orberad login-proxy <command>` prints, as its arguments."""
    lines = site.orberad("login-proxy", command).stdout.splitlines()
    (found,) = [line.strip() for line in lines if line.strip().startswith(starting)]
    return shlex.split(found)[1:]


def pair_on_the_page(site, page) -> None:
    code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
    if not page.locator("#code").is_visible():
        page.get_by_text("Pair with a code from the host").click()
    page.locator("#code").fill(code)
    page.get_by_role("button", name="Pair", exact=True).click()
    page.wait_for_url("**/app/**")
    page.locator(".list").wait_for()


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_first_sign_in_with_nobody_listed(behind, look, size, scheme):
    """A new owner who does not know their name at the proxy, following what is printed."""
    site = behind(confirm=True, listed=False)
    page, watch, shot = look
    watch.allow("403")
    page.goto(f"{site.public_url}/login")
    page.locator("#code").wait_for()
    assert page.get_by_role("button", name="Continue with Authelia").count() == 0
    shot("nobody-listed")
    site.orberad(*printed(site, "check", "orberad web login try"))
    page.reload()
    page.get_by_role("button", name="Continue with Authelia").click()
    page.get_by_text("nobody is listed for this method yet").wait_for()
    site.orberad(*printed(site, "seen", "orberad web login add identity"))
    page.reload()
    page.get_by_text("Authelia knows you, but this machine is new here").wait_for()
    pair_on_the_page(site, page)
    assert method(page) == "login-proxy"
    checked = json.loads(site.orberad("login-proxy", "check", "--json").stdout)["checks"]
    assert checked[-1]["status"] == "ok"
    assert_clean(watch)


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_ambient_sign_in(behind, look, size, scheme):
    site = behind()
    page, watch, shot = look
    page.goto(f"{site.public_url}/login")
    page.wait_for_url("**/app/**")
    page.locator(".list .card").first.wait_for()
    shot("signed-in")
    assert method(page) == "login-proxy"
    assert_clean(watch)


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_unlisted_user_sees_plain_refusal(behind, look, size, scheme):
    site = behind("bob")
    page, watch, shot = look
    watch.allow("403")  # the browser's own note about the refused request
    page.goto(f"{site.public_url}/login")
    button = page.get_by_role("button", name="Continue with Authelia")
    button.wait_for()
    page.get_by_text("Pair with a code from the host").wait_for()
    shot("offer")
    button.click()
    page.get_by_text("That sign-in did not work.").wait_for()
    shot("refused")
    watch.allow("401")
    assert page.evaluate("fetch('/api/session').then((r) => r.status)") == 401
    assert_clean(watch)


@pytest.mark.parametrize(("size", "scheme"), LOOKS)
def test_new_machine_banner(behind, look, size, scheme):
    site = behind(confirm=True)
    page, watch, shot = look
    watch.allow("403")
    page.goto(f"{site.public_url}/login")
    page.get_by_text("Authelia knows you, but this machine is new here").wait_for()
    shot("new-machine")
    pair_on_the_page(site, page)
    assert method(page) == "login-proxy"
    assert_clean(watch)
