"""A real server process with the fixture fleet: signing in, confirming, revoking."""

from __future__ import annotations

import json

import pytest
from orberad.auth import csrf
from tests.support.real import (
    CHROME,
    FIREFOX,
    Site,
    cookie_of,
    device_of,
    refused,
)

PUBLIC = "https://agents.example.com"


@pytest.fixture
def site(tmp_path, short_dir):
    with Site(tmp_path, short_dir) as made:
        made.configure()
        yield made


def fixture(site: Site, **options) -> Site:
    return site.configure(**options).start("--fixture")


def test_signs_in_when_confirmation_is_off(site) -> None:
    fixture(site, confirm=False).list_owner()
    reply = site.sign_in()
    assert reply.status == 200, reply.body
    found = device_of(site, reply)
    assert (found["method"], found["subject"]) == ("login-proxy", "alice")


def test_new_machine_then_confirmed_by_pairing(site) -> None:
    fixture(site).list_owner()
    first = site.sign_in()
    assert (first.status, first.json()["code"]) == (403, "new_machine"), first.body
    assert not first.cookies
    code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
    body = {"code": code, "confirm_machine": True}
    paired = site.request("POST", "/login/pair", body, headers={"Remote-User": "alice"})
    assert paired.status == 200, paired.body
    assert device_of(site, paired)["method"] == "login-proxy"
    assert site.sign_in().status == 200
    assert site.sign_in(agent=CHROME).json()["code"] == "new_machine"


def test_direct_listener_ignores_the_header(site) -> None:
    fixture(site, confirm=False).list_owner()
    reply = site.browser().post("/login/login-proxy/verify", {}, headers={"remote-user": "alice"})
    refused(reply)


def test_repeated_header_is_refused(site) -> None:
    fixture(site, confirm=False).list_owner()
    answer = site.raw(["Remote-User: alice", "Remote-User: alice"])
    assert answer.startswith(b"HTTP/1.1 400"), answer
    assert b"set-cookie" not in answer.lower()


@pytest.mark.parametrize(
    "value",
    ["alice,bob", "al ice", "", "a" * 256, "alicé"],
    ids=["comma", "space", "empty", "long", "latin1"],
)
def test_bad_values_are_refused(site, value: str) -> None:
    fixture(site, confirm=False).list_owner()
    refused(site.sign_in(value))


def test_revoke_blocks_that_browser_kind_only(site) -> None:
    fixture(site, confirm=False).list_owner()
    firefox, twice = site.sign_in(agent=FIREFOX), site.sign_in(agent=FIREFOX)
    chrome = site.sign_in(agent=CHROME)
    site.orberad("web", "revoke", device_of(site, firefox)["id"])
    for reply, status in ((firefox, 401), (twice, 401), (chrome, 200)):
        assert site.request("GET", "/api/session", cookie=cookie_of(reply)).status == status
    refused(site.sign_in(agent=FIREFOX))
    refused(site.sign_in(agent=FIREFOX.replace("120.0", "121.0")))
    assert site.sign_in(agent=CHROME).status == 200


def test_a_revoked_browser_stays_out_until_unblocked(site) -> None:
    """With confirmation on: the proxy still names the user, and a confirming code does not help."""
    fixture(site).list_owner()

    def confirm():
        code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
        body = {"code": code, "confirm_machine": True}
        return site.request("POST", "/login/pair", body, headers={"Remote-User": "alice"})

    first = device_of(site, confirm())
    assert first["method"] == "login-proxy"
    site.orberad("web", "revoke", first["id"])
    refused(site.sign_in())
    again = confirm()  # the code itself still lets the person in, as an ordinary pairing
    assert device_of(site, again)["method"] == "pair"
    refused(site.sign_in())
    listed = json.loads(site.orberad("web", "login", "list", "--json").stdout)
    hint = first["device_hint"]
    assert hint in json.dumps(listed)
    site.orberad("web", "login", "unblock", "login-proxy", hint)
    assert site.sign_in().status == 200


def test_signing_out_while_the_proxy_still_names_the_user(site) -> None:
    """The page stops signing in by itself; pressing the button signs in again."""
    fixture(site, confirm=False).list_owner()
    reply = site.sign_in()
    cookie, hint = cookie_of(reply), device_of(site, reply)["device_hint"]
    token = csrf.token_for(cookie.partition("=")[2])
    out = site.request(
        "POST", "/api/session/logout", {}, cookie=cookie, headers={csrf.HEADER: token}
    )
    assert out.status == 200, out.body
    assert site.request("GET", "/api/session", cookie=cookie).status == 401
    (marker,) = [c.partition(";")[0] for c in out.cookies if "_out_" in c]

    def auto(**headers) -> bool:
        methods = site.request("GET", "/login/state", headers=headers).json()["methods"]
        return {m["id"]: m for m in methods}["login-proxy"]["auto"]

    assert auto(Cookie=marker) is False
    assert auto() is True
    assert site.sign_in(headers={"Cookie": marker}).status == 200
    assert (
        hint not in site.orberad("web", "login", "list", "--json").stdout
    )  # signing out blocks nothing


def test_unlisted_user_is_noted(site) -> None:
    fixture(site, confirm=False).list_owner()
    refused(site.sign_in("bob"))
    codes = [line["code"] for line in site.audit() if line["action"] == "login"]
    assert "not_owner" in codes
    rows = json.loads(site.orberad("login-proxy", "seen", "--json").stdout)["seen"]
    command = "orberad web login add identity login-proxy bob"
    assert [(row["subject"], row["command"]) for row in rows] == [("bob", command)]
    site.orberad(*command.split()[1:])
    assert device_of(site, site.sign_in("bob"))["subject"] == "bob"


def test_check_command(site) -> None:
    fixture(site).list_owner()
    found = site.orberad("login-proxy", "check", "--json")
    checks = {item["id"]: item["status"] for item in json.loads(found.stdout)["checks"]}
    assert checks["socket"] == "warn"
    assert checks["identity"] == "ok"


def test_public_class_counts_sso(site) -> None:
    site.configure(public_url=PUBLIC, confirm=False)
    assert "No sign-in method fits" in site.refuses_to_start()
    site.list_owner()
    site.start("--fixture")
    reply = site.sign_in()
    assert reply.status == 200, reply.body
    assert "Secure" in next(line for line in reply.cookies if "Max-Age=0" not in line)
    refused(site.sign_in("bob"))
