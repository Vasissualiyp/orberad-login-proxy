"""`orberad login-proxy check|seen`: both only read."""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, TextIO

from orberad.auth.exposure import ExposureError, parse_listen
from orberad.auth.identities import Identities
from orberad.kernel.store import JsonStore

from orberad_login_proxy import config
from orberad_login_proxy.seen import Seen, add_command

EXAMPLE = '[plugins.login-proxy]\npreset = "authelia"'
LISTENER = '[[web.listen]]\naddress = "unix:{}/run/proxy.sock"\ntrust = "proxy"'
SKIPPED = ("warn", "not checked: fix the lines above first", "")
# Before `orberad web login try` an entry of this name brought the button up. It never signs in (a
# header value holds no space), but core counts it as listed.
HELPER = "first sign-in"
ADD = "orberad web login add identity login-proxy"
FIRST = (
    f"{ADD} YOUR-USER-AT-THE-PROXY\n"
    "If you do not know that name, run these; between them open the login page through the proxy\n"
    "and press the button:\n"
    "orberad web login try login-proxy\n"
    "orberad login-proxy seen"
)
Result = tuple[str, str, str]  # status, detail, fix


def _listeners(booted: Any) -> tuple[list[Any], Result]:
    try:
        found = [parse_listen(e, own_uid=os.getuid()) for e in booted.config.get("web.listen", [])]
    except ExposureError:
        why = "the listeners are not valid; run orberad doctor --exposure"
        return [], ("fail", why, "")
    proxies = [spec for spec in found if spec.trust == "proxy"]
    if not proxies:
        fix = LISTENER.format(booted.paths.state_dir)
        return [], ("fail", 'no listener has trust = "proxy"', fix)
    return proxies, ("ok", ", ".join(spec.address for spec in proxies), "")


def _headers(found: config.ProxyConfig, proxies: list[Any]) -> Result:
    names = [name for name in (found.user_header, found.label_header) if name]
    fix = f"identity_headers = {json.dumps(names)}"
    # Another proxy listener (a tunnel for another method) need not pass the user header on.
    passing = [spec for spec in proxies if found.user_header in spec.identity_headers]
    if not passing:
        return "fail", f"no proxy listener passes {found.user_header} on", fix
    if any(name not in spec.identity_headers for spec in passing for name in names):
        return "warn", f"{found.label_header} is not passed on, so there is no label", fix
    return "ok", f"passed on by {', '.join(spec.address for spec in passing)}", ""


def _machines(booted: Any) -> Result:
    confirm = booted.config.get("login.login-proxy.confirm_new_machines")
    if confirm is False:
        why = "every kind of browser of a listed user signs in without your confirmation"
        return "warn", why, ""
    if confirm is not None and confirm is not True:
        return "warn", "not true or false; core treats it as true", ""
    return "ok", "you confirm each new kind of browser once", ""


def _identity(booted: Any) -> Result:
    listed = Identities(booted.paths).list()["items"]
    subjects = {i.get("subject") for i in listed if i.get("provider") == "login-proxy"}
    remove = f"orberad web login remove identity login-proxy '{HELPER}'"
    if subjects == {HELPER}:
        why = "only a helper entry is listed, which is nobody: press the button it shows, see who"
        why += " it was, list yourself, and remove the helper last"
        return "warn", why, f"orberad login-proxy seen\n{remove}"
    if HELPER in subjects:
        why = "a helper entry is listed that is nobody, yet counts as a sign-in method; remove it"
        return "warn", why, remove
    if subjects:
        return "ok", "somebody is listed", ""
    why = "nobody listed yet, so the login page does not offer this method"
    return "warn", why, FIRST


def checks(booted: Any) -> list[dict[str, str]]:
    found = config.from_config(booted.config)
    results: dict[str, Result] = {}
    if found.state == "off":
        results["config"] = ("fail", "not set up", EXAMPLE)
    elif found.state == "invalid":
        results["config"] = ("fail", " ".join(found.problems), "")
    else:
        results["config"] = ("ok", f"the user is named by {found.config.user_header}", "")
    proxies, results["listener"] = _listeners(booted)
    ready = found.config is not None and bool(proxies)
    results["headers"] = _headers(found.config, proxies) if ready else SKIPPED
    if booted.config.get("web.public_url"):
        results["public_url"] = ("ok", "set", "")
    else:
        fix = '[web]\npublic_url = "https://agents.example.com"'
        results["public_url"] = ("fail", "web.public_url is not set", fix)
    if not proxies:
        results["socket"] = SKIPPED
    elif any(spec.kind == "unix" for spec in proxies):
        why = "every process of yours, agents included, can claim any user on this socket"
        results["socket"] = ("warn", why, "")
    else:
        results["socket"] = ("ok", "secret and peer list prove the proxy", "")
    results["machines"] = _machines(booted)
    results["identity"] = _identity(booted)
    return [
        {"id": key, "status": status, "detail": detail, "fix": fix}
        for key, (status, detail, fix) in results.items()
    ]


def _check(args: argparse.Namespace, out: TextIO) -> int:
    found = checks(args.booted)
    ok = all(item["status"] != "fail" for item in found)
    if args.json:
        print(json.dumps({"ok": ok, "checks": found}), file=out)
    else:
        for item in found:
            print(f"{item['status']:<4}  {item['id']:<10}  {item['detail']}", file=out)
            for line in item["fix"].splitlines():
                print(f"      {line}", file=out)
    return 0 if ok else 1


def _seen(args: argparse.Namespace, out: TextIO) -> int:
    booted = args.booted
    path = booted.paths.plugin_state_dir / "login-proxy" / "seen.json"
    rows = Seen(JsonStore(path, clock=booted.clock)).rows()
    rows = [{**row, "command": add_command("login-proxy", row)} for row in rows]
    found = config.from_config(booted.config).config
    label = found.label if found else config.DEFAULT_LABEL
    if args.json:
        print(json.dumps({"seen": rows}), file=out)
    elif not rows:
        print(f"Nobody has signed in through {label} yet.", file=out)
    else:
        print(
            f"Signed in at {label} lately, newest first. A row only says who signed in at the "
            "proxy: add only your own identity.",
            file=out,
        )
        for row in rows:
            print(f"{row['at']}  {row['label'] or row['subject']}  from {row['client']}", file=out)
            print(f"  {row['command']}", file=out)
    return 0


class Command:
    def configure(self, parser: argparse.ArgumentParser) -> None:
        verbs = parser.add_subparsers(dest="verb", required=True, metavar="COMMAND")
        for name, text in (("check", "check the settings"), ("seen", "who signed in lately")):
            verb = verbs.add_parser(name, help=text)
            # SUPPRESS: a --json given before the subcommand is not overwritten.
            verb.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    def run(self, args: argparse.Namespace, out: TextIO) -> int:
        args.json = getattr(args, "json", False)
        return {"check": _check, "seen": _seen}[args.verb](args, out)


COMMAND = Command()
