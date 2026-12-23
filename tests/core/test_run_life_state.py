# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a run leaves on the disk for others: a reservation that must not outlive a power cut,
and files that the unprivileged dashboard can read when it was root that ran the scan."""
from __future__ import annotations

import errno
import json
import logging
import os
import subprocess
import sys

import pytest

from core import readiness, state
from core.config import Config
from core.kb import KnowledgeBase
from core.schema import RunResult, utcnow_iso
from core.store import NotSaved, Store
from tests.core.test_v5_chain import lab  # noqa: F401


@pytest.fixture
def boot(tmp_path, monkeypatch):
    """Starts the machine once more: the process numbers begin again."""
    said = tmp_path / "boot_id"
    monkeypatch.setattr(state, "_BOOT_ID", said)

    def start(name):
        said.unlink(missing_ok=True)
        if name:
            said.write_text(f"{name}\n")
    start("first")
    return start


@pytest.fixture
def somebody():
    """A living process that has nothing to do with it."""
    p = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                         stdin=subprocess.PIPE)
    yield p.pid
    p.communicate(timeout=10)


# --------------------------------------------------------------------------- #
# who holds the Wi-Fi adapter, and the serial port
# --------------------------------------------------------------------------- #
def _claimed_by(cfg, pid):
    """A scan of process ``pid`` reserves the adapter; the registry as others read it."""
    assert state.get_interface_registry(cfg).claim("wlan1", "r1", "monitor", "wifi_scan")[0]
    path = state.state_path(cfg)
    held = json.loads(path.read_text())
    held["wlan1"]["pid"] = pid
    path.write_text(json.dumps(held))
    return state.InterfaceRegistry(path)


def test_a_reservation_does_not_outlive_the_boot_it_was_made_in(tmp_path, boot, somebody):
    reg = _claimed_by(Config(root=tmp_path), somebody)
    assert not reg.claim("wlan1", "r2")[0] and reg.holder_label("wlan1") == "wifi_scan"
    assert reg.reservations()["wlan1"]["alive"] is True and reg.reset_dead() == []
    boot("second")                                         # the same number, somebody else
    assert reg.busy_reason("wlan1") == "" and reg.holder_label("wlan1") == ""
    assert reg.reservations()["wlan1"]["alive"] is False
    assert reg.claim("wlan1", "r2") == (True, "")
    assert reg.reservations()["wlan1"]["run_id"] == "r2"


def test_the_dashboard_drops_it_when_it_starts(tmp_path, boot, somebody):
    reg = _claimed_by(Config(root=tmp_path), somebody)
    boot("second")
    assert reg.reset_dead() == ["wlan1"] and reg.reservations() == {}


@pytest.mark.parametrize("then, now", [("", "second"), ("first", ""), ("", "")])
def test_without_a_boot_to_compare_the_number_decides(tmp_path, boot, somebody, then, now):
    """An entry from before there was one, or a system that does not say."""
    boot(then)
    reg = _claimed_by(Config(root=tmp_path), somebody)
    boot(now)
    assert not reg.claim("wlan1", "r2")[0] and reg.reset_dead() == []
    held = json.loads(state.state_path(Config(root=tmp_path)).read_text())
    del held["wlan1"]["boot"]
    state.state_path(Config(root=tmp_path)).write_text(json.dumps(held))
    old = state.InterfaceRegistry(state.state_path(Config(root=tmp_path)))
    assert not old.claim("wlan1", "r2")[0]


def test_an_owner_that_has_ended_is_dead_in_every_boot(boot):
    gone = subprocess.Popen(["true"])
    gone.wait()
    for record in ({"pid": gone.pid, "boot": "first"}, {"pid": gone.pid}, {"boot": "first"}, {}):
        assert state.owner_alive(record) is False
    assert state.owner_alive({"pid": os.getpid(), "boot": "first"}) is True
    assert state.owner_alive({"pid": os.getpid(), "boot": "zeroth"}) is False


def test_the_serial_port_follows_the_same_rule(tmp_path, boot, somebody):
    cfg, port = Config(root=tmp_path), "/dev/ttyACM0"
    state.claim_serial(port, label="sensor bridge", config=cfg)
    path = state.serial_state_path(cfg)
    claim = json.loads(path.read_text())[port]
    path.write_text(json.dumps({port: {**claim, "pid": somebody}}))
    assert "sensor bridge" in state.serial_claimed_by_other(port, config=cfg)
    boot("second")
    assert state.serial_claimed_by_other(port, config=cfg) == ""
    path.write_text(json.dumps({port: {"pid": somebody}}))           # left by an older version
    assert str(somebody) in state.serial_claimed_by_other(port, config=cfg)


def test_the_kernel_names_this_boot():
    assert state.boot_id() == state.boot_id() != "" or not state._BOOT_ID.exists()


# --------------------------------------------------------------------------- #
# what a root run creates
# --------------------------------------------------------------------------- #
OWNER = (1234, 5678)


@pytest.fixture
def as_root(tmp_path, monkeypatch):
    """Root, in a tree that belongs to somebody else. Notes who was given what."""
    given, real = {}, os.stat

    class Theirs:
        st_uid, st_gid = OWNER

        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return getattr(self._st, name)

    def stat(path, *a, **kw):
        st = real(path, *a, **kw)
        return st if isinstance(path, int) else Theirs(st)

    def name_of(fd):
        return os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))
    monkeypatch.setattr(state.os, "geteuid", lambda: 0)
    monkeypatch.setattr(state.os, "stat", stat)
    monkeypatch.setattr(state.os, "fchown", lambda fd, u, g: given.__setitem__(name_of(fd), (u, g)))
    monkeypatch.setattr(state.os, "chown", lambda path, u, g, follow_symlinks=True:
                        given.__setitem__(os.path.basename(path), (u, g, follow_symlinks)))
    return given


def _store(path):
    run = RunResult(run_id="r1", workflow="w", target="192.0.2.0/24", started_at=utcnow_iso())
    return Store(run, path)


def test_the_result_of_a_root_run_goes_to_the_owner_of_the_folder(tmp_path, as_root):
    (tmp_path / "results").mkdir()
    store = _store(tmp_path / "results" / "r1.json")
    store.save()
    (new,) = as_root                                       # before it gets its name
    assert as_root[new] == OWNER and new.startswith(".tmp-")
    as_root.clear()
    store.save()
    assert len(as_root) == 1                               # every save makes a new file


def test_a_file_that_a_tool_has_made_goes_there_too(tmp_path, as_root):
    for name in ("a.pcap", "twice.pcap", "elsewhere"):
        (tmp_path / name).write_bytes(b"x")
    os.link(tmp_path / "twice.pcap", tmp_path / "other-name")
    (tmp_path / "link.pcap").symlink_to(tmp_path / "elsewhere")
    for name in ("a.pcap", "twice.pcap", "link.pcap", "missing.pcap"):
        state.hand_over(tmp_path / name)
    assert as_root == {"a.pcap": OWNER}


def test_so_do_the_folders_it_had_to_make(tmp_path, as_root):
    _store(tmp_path / "data" / "results" / "r1.json").save()
    made = {k: v for k, v in as_root.items() if len(v) == 3}
    assert made == {"data": (*OWNER, False), "results": (*OWNER, False)}


def test_and_the_lock_of_the_run_slot(tmp_path, as_root):
    with readiness.run_lock(Config(root=tmp_path), "quick_recon"):
        pass
    assert as_root["run.lock"] == OWNER and as_root["state"] == (*OWNER, False)


def test_nothing_of_a_first_scan_stays_with_root(lab, as_root):  # noqa: F811
    """A new installation, and the whole engine: afterwards an ordinary user can scan, too."""
    lab.on("red.a").rules("rules: []").run(["red.a"])
    folders = {name for name, given in as_root.items() if len(given) == 3}
    files = {name for name, given in as_root.items() if given == OWNER}
    assert {"data", "results", "logs", "models", "state", "captures"} <= folders
    assert {"kb.sqlite", "run.lock"} <= files and any(f.startswith(".tmp-") for f in files)
    made = {p.name for p in lab.root.rglob("*")} - {"workflows", "workflows.yaml", "triggers.yaml"}
    assert made - {"r1.json"} <= set(as_root)              # it had another name before


def test_a_knowledge_base_that_is_there_is_not_touched(tmp_path, as_root):
    """It may be a link by now, and a root run must not give away what that points at."""
    (tmp_path / "elsewhere").touch()
    (tmp_path / "kb.sqlite").symlink_to(tmp_path / "elsewhere")
    KnowledgeBase(tmp_path / "kb.sqlite").close()
    assert as_root == {}


def test_a_result_is_for_its_owner_only(tmp_path):
    """It lists what is open on the network."""
    before = os.umask(0)
    try:
        store = _store(tmp_path / "r1.json")
        for _ in range(2):
            store.save()
            assert (tmp_path / "r1.json").stat().st_mode & 0o777 == 0o600
    finally:
        os.umask(before)


def test_a_link_in_the_place_of_a_result_is_replaced_not_followed(tmp_path, as_root):
    victim = tmp_path / "victim"
    victim.write_text("keep me")
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "r1.json").symlink_to(victim)
    _store(tmp_path / "results" / "r1.json").save()
    assert victim.read_text() == "keep me" and "victim" not in as_root
    assert json.loads((tmp_path / "results" / "r1.json").read_text())["run_id"] == "r1"
    assert not (tmp_path / "results" / "r1.json").is_symlink()


def test_an_owner_that_cannot_be_set_costs_a_warning_not_the_result(tmp_path, as_root,
                                                                    monkeypatch, caplog):
    def refused(*a, **kw):
        raise PermissionError(errno.EPERM, "Operation not permitted")
    monkeypatch.setattr(state.os, "fchown", refused)
    monkeypatch.setattr(state.os, "chown", refused)
    monkeypatch.setattr(logging.getLogger("sentinel"), "propagate", True)
    _store(tmp_path / "data" / "results" / "r1.json").save()
    assert (tmp_path / "data" / "results" / "r1.json").exists()
    assert "could not be given" in caplog.text and "stays root's" in caplog.text


def test_an_ordinary_user_gives_nothing_away(tmp_path, monkeypatch):
    monkeypatch.setattr(state.os, "geteuid", lambda: 1000)
    for name in ("fchown", "chown"):
        monkeypatch.setattr(state.os, name, lambda *a, **kw: pytest.fail("as an ordinary user"))
    _store(tmp_path / "data" / "results" / "r1.json").save()
    with readiness.run_lock(Config(root=tmp_path), "quick_recon"):
        pass


# --------------------------------------------------------------------------- #
# a result that could not be written
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cause, text, full", [
    (OSError(errno.ENOSPC, os.strerror(errno.ENOSPC)), "not saved: the disk is full", True),
    (OSError(errno.EDQUOT, os.strerror(errno.EDQUOT)), "not saved: the disk is full", True),
    (OSError(errno.EROFS, "Read-only file system"), "not saved: Read-only file system", False),
    (PermissionError(errno.EACCES, "Permission denied"), "not saved: Permission denied", False),
    (OSError("odd"), "not saved: odd", False)])
def test_why_it_was_not_saved_is_told_in_words(cause, text, full):
    e = NotSaved(cause)
    assert (str(e), e.disk_full, e.errno) == (text, full, cause.errno)
    assert isinstance(e, OSError)


@pytest.mark.parametrize("error", [OSError(errno.ENOSPC, "No space left on device"),
                                   KeyboardInterrupt()])
def test_a_save_that_fails_keeps_the_last_one_and_leaves_nothing(tmp_path, monkeypatch, error):
    store = _store(tmp_path / "r1.json")
    store.save()
    store.run.workflow = "changed"

    def fails(fd):
        raise error
    monkeypatch.setattr("core.store.os.fsync", fails)
    with pytest.raises(type(error)):
        store.save()
    assert os.listdir(tmp_path) == ["r1.json"]
    assert json.loads((tmp_path / "r1.json").read_text())["workflow"] == "w"
