import shlex

from agentctl_core.kernel.clock import FakeClock
from agentctl_core.kernel.store import JsonStore

from actl_login_proxy.seen import Seen, add_command


def make(tmp_path) -> tuple[Seen, FakeClock, JsonStore]:
    clock = FakeClock()
    store = JsonStore(tmp_path / "seen.json", clock=clock)
    return Seen(store, clock=clock), clock, store


def test_newest_first_and_capped(tmp_path) -> None:
    seen, clock, _ = make(tmp_path)
    for number in range(12):
        seen.note(f"user{number}", "", "192.0.2.7")
        clock.advance(1)
    subjects = [row["subject"] for row in seen.rows()]
    assert subjects == [f"user{number}" for number in range(11, 1, -1)]


def test_quiet_minute(tmp_path) -> None:
    seen, clock, store = make(tmp_path)
    seen.note("alice", "", "192.0.2.7")
    seen.note("bob", "", "192.0.2.7")
    rev = store.read()["rev"]
    clock.advance(59)
    seen.note("alice", "", "192.0.2.8")
    assert store.read()["rev"] == rev
    clock.advance(2)
    seen.note("alice", "", "192.0.2.8")
    assert [row["subject"] for row in seen.rows()] == ["alice", "bob"]
    assert seen.rows()[0]["client"] == "192.0.2.8"


def test_labels_cleaned(tmp_path) -> None:
    seen, _, _ = make(tmp_path)
    seen.note("alice", "Al\x1bice\n" + "x" * 80, "192.0.2.7\r\n")
    row = seen.rows()[0]
    assert row["label"].isprintable()
    assert len(row["label"]) <= 40
    assert row["client"] == "192.0.2.7"


def test_a_broken_store_does_not_stop_a_sign_in(tmp_path) -> None:
    seen, _, store = make(tmp_path)
    store.write({"items": [7]})
    seen.note("alice", "", "192.0.2.7")


def test_add_command_is_shell_quoted() -> None:
    subject, label = "a'b;$(x)", "Alice 'the' $first"
    words = shlex.split(add_command("login-proxy", {"subject": subject, "label": label}))
    assert words == [
        "actl",
        "web",
        "login",
        "add",
        "identity",
        "login-proxy",
        subject,
        "--label",
        label,
    ]
    assert add_command("login-proxy", {"subject": "alice", "label": ""}).endswith(" alice")
