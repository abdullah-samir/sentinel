# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — provisioning IPC (the privilege boundary).

Uses a REAL AF_UNIX socket in a temp dir (local, deterministic — no networking) plus
a fake handler that records what it receives, proving the portal→service path only
ever forwards validated {action,ssid,password} and that malformed input is rejected
before the handler runs.
"""
from __future__ import annotations

import os
import re
import stat
import threading
import time
from pathlib import Path

from core import provisioning_ipc as IPC


# ── validate_request (unit) ─────────────────────────────────────────────────────
def test_validate_known_actions_and_join_fields():
    ok, _, clean = IPC.validate_request({"action": "status"})
    assert ok and clean == {"action": "status"}
    ok, _, clean = IPC.validate_request(
        {"action": "join", "ssid": "Home", "password": "correcthorse", "hidden": True})
    assert ok and clean["ssid"] == "Home" and clean["password"] == "correcthorse"
    assert clean["hidden"] is True
    # open network: empty password allowed
    ok, _, clean = IPC.validate_request({"action": "join", "ssid": "Open", "password": ""})
    assert ok and clean["password"] == ""


def test_validate_rejects_bad_requests():
    assert IPC.validate_request("nope")[0] is False
    assert IPC.validate_request({"action": "reboot"})[0] is False     # unknown
    assert IPC.validate_request({"action": "join"})[0] is False       # no ssid
    assert IPC.validate_request({"action": "join", "ssid": "x" * 33,
                                 "password": "12345678"})[0] is False  # ssid too long
    assert IPC.validate_request({"action": "join", "ssid": "ok",
                                 "password": "x" * 64})[0] is False    # psk too long
    assert IPC.validate_request({"action": "join", "ssid": "ok",
                                 "password": "short"})[0] is False     # psk < 8
    assert IPC.validate_request({"action": "join", "ssid": "a\nb",
                                 "password": "12345678"})[0] is False  # ctrl char
    assert IPC.validate_request({"action": "join", "ssid": "ok",
                                 "password": "pass\x00word"})[0] is False


def test_safe_for_log_redacts_password():
    red = IPC.safe_for_log({"action": "join", "ssid": "Home", "password": "secret"})
    assert red["password"] == "***" and red["ssid"] == "Home"


# ── socket round-trip (real AF_UNIX, temp dir) ──────────────────────────────────
def _run_server(sock_path, handler, stop):
    t = threading.Thread(target=IPC.serve,
                         kwargs={"socket_path": sock_path, "handler": handler,
                                 "stop_event": stop}, daemon=True)
    t.start()
    for _ in range(1000):
        if _listens(sock_path):
            break
        time.sleep(0.01)
    return t


def _listens(sock_path):
    """Does somebody listen there? That the file exists is not enough: bind() makes it, and until
    listen() a connection is refused. Asking the kernel makes no connection of its own."""
    for line in Path("/proc/net/unix").read_text().splitlines()[1:]:
        flags, *_, path = line.split(maxsplit=7)[3:]
        if path == sock_path:
            return int(flags, 16) & 0x10000 != 0                        # __SO_ACCEPTCON
    return False


def test_valid_request_reaches_handler(tmp_path):
    received = []
    sp = str(tmp_path / "prov.sock")
    stop = threading.Event()
    t = _run_server(sp, lambda req: (received.append(req) or {"ok": True, "state": "ap"}), stop)
    try:
        resp = IPC.send_request(sp, {"action": "join", "ssid": "Net", "password": "12345678"},
                                timeout=5)
        assert resp["ok"] is True and resp["state"] == "ap"
        assert received == [{"action": "join", "ssid": "Net", "password": "12345678",
                             "hidden": False}]
    finally:
        stop.set(); t.join(timeout=3)


def test_malformed_request_rejected_without_calling_handler(tmp_path):
    called = []
    sp = str(tmp_path / "prov.sock")
    stop = threading.Event()
    t = _run_server(sp, lambda req: called.append(req) or {"ok": True}, stop)
    try:
        # unknown action -> error, handler NOT called
        resp = IPC.send_request(sp, {"action": "rm-rf"}, timeout=5)
        assert resp["ok"] is False and "action" in resp["error"]
        assert called == []
    finally:
        stop.set(); t.join(timeout=3)


def test_client_degrades_when_service_down(tmp_path):
    resp = IPC.send_request(str(tmp_path / "nope.sock"), {"action": "status"}, timeout=1)
    assert resp["ok"] is False and "unavailable" in resp["error"]


def test_handler_exception_does_not_crash_loop(tmp_path):
    sp = str(tmp_path / "prov.sock")
    stop = threading.Event()

    def boom(req):
        raise RuntimeError("kaboom")

    t = _run_server(sp, boom, stop)
    try:
        resp = IPC.send_request(sp, {"action": "status"}, timeout=5)
        assert resp["ok"] is False and resp["error"] == "internal error"
        # server still alive -> a second request still gets a response
        resp2 = IPC.send_request(sp, {"action": "ping"}, timeout=5)
        assert resp2["ok"] is False and resp2["error"] == "internal error"
    finally:
        stop.set(); t.join(timeout=3)


# ── who may connect ─────────────────────────────────────────────────────────────
def test_socket_belongs_to_the_portals_group(tmp_path, monkeypatch):
    calls = []
    real_chmod = os.chmod
    monkeypatch.setattr(IPC.grp, "getgrnam", lambda n: type("G", (), {"gr_gid": 4242})
                        if n == "portal" else (_ for _ in ()).throw(KeyError(n)))
    monkeypatch.setattr(IPC.os, "chown", lambda p, u, g: calls.append(("chown", u, g)))
    monkeypatch.setattr(IPC.os, "chmod",
                        lambda p, m: (calls.append(("chmod", m)), real_chmod(p, m)))
    sp = str(tmp_path / "prov.sock")
    stop = threading.Event()
    stop.set()
    seen = {}
    monkeypatch.setattr(IPC.os, "unlink", lambda p: seen.update(mode=os.stat(p).st_mode))
    IPC.serve(sp, lambda r: {}, stop_event=stop, group="portal")
    # the group first, then the mode that lets it in; the owner stays as it is
    assert calls == [("chown", -1, 4242), ("chmod", 0o660)]
    assert stat.S_IMODE(seen["mode"]) == 0o660                 # nobody else


def test_unknown_group_is_an_error_in_the_log_not_an_open_socket(tmp_path, caplog):
    sp = str(tmp_path / "prov.sock")
    stop = threading.Event()
    t = threading.Thread(target=IPC.serve, args=(sp, lambda r: {"ok": True}), daemon=True,
                         kwargs={"stop_event": stop, "group": "no-such-group-here"})
    t.start()
    try:
        for _ in range(200):
            if caplog.records and os.path.exists(sp):
                break
            time.sleep(0.01)
        assert "no-such-group-here" in caplog.text
        assert stat.S_IMODE(os.stat(sp).st_mode) & 0o007 == 0
    finally:
        stop.set(); t.join(timeout=3)


def test_units_agree_on_socket_and_group():
    units = Path(__file__).resolve().parents[2] / "deploy" / "systemd"
    root = (units / "sentinel-provisioning.service").read_text(encoding="utf-8")
    portal = (units / "sentinel-portal.service").read_text(encoding="utf-8")

    def val(text, key):
        return re.search(rf"^{key}=(.*)$", text, re.M).group(1)

    assert val(root, "Environment=SENTINEL_PROV_GROUP") == val(portal, "Group")
    assert val(root, "Environment=SENTINEL_PROV_SOCKET") \
        == val(portal, "Environment=SENTINEL_PROV_SOCKET") == IPC.DEFAULT_SOCKET_PATH
    assert val(portal, "User") != "root"


def test_ssid_is_measured_in_bytes():
    def ok(ssid):
        return IPC.validate_request({"action": "join", "ssid": ssid, "password": ""})[0]
    assert ok("é" * 16) and not ok("é" * 17)                    # 32 and 34 bytes
    assert ok(" John's iPhone ") and not ok("\ud800")


# ── choosing the Wi-Fi from the dashboard or the panel ─────────────────────────
def _use(**fields):
    return IPC.validate_request({"action": "wifi_use", **fields})


def test_wifi_requests_carry_only_what_is_known():
    for action in ("wifi", "wifi_look"):
        assert IPC.validate_request({"action": action, "ssid": "x"}) == (
            True, "", {"action": action})
    assert _use(uuid="u-home", iface="wlan9")[2] == {
        "action": "wifi_use", "uuid": "u-home", "stay": False}
    assert _use(ssid="Cafe", password="plum-tea-otter", hidden=True, stay=True)[2] == {
        "action": "wifi_use", "ssid": "Cafe", "password": "plum-tea-otter", "hidden": True,
        "stay": True}
    assert _use(ssid="Open")[2]["password"] == ""


def test_names_and_passwords_are_passed_on_exactly():
    for name in ('Joe\'s "Bar": 5\\6', "café ☕", "شبكة", " two ends ", "-dash", "--ask", "$(id)"):
        ok, error, clean = _use(ssid=name, password="-secret word\\: \"x\"")
        assert (ok, clean["ssid"], clean["password"]) == (
            True, name, "-secret word\\: \"x\""), error


def test_wifi_use_says_in_a_sentence_what_is_wrong():
    for fields in ({}, {"ssid": ""}, {"ssid": 5}, {"ssid": "x" * 33}, {"ssid": "é" * 17},
                   {"ssid": "\ud800"}, {"ssid": "a\nb"}, {"ssid": "ok", "password": "short"},
                   {"ssid": "ok", "password": "x" * 64}, {"ssid": "ok", "password": "é" * 40},
                   {"ssid": "ok", "password": "pass\x00word"}, {"ssid": "ok", "password": 12345678},
                   {"ssid": "ok", "password": "\ud800" * 9},
                   {"uuid": "u home"}, {"uuid": "-u"}, {"uuid": "../x"}, {"uuid": ["u"]},
                   {"uuid": "u" * 65}, {"uuid": "u\n"},
                   {"uuid": "u-home", "ssid": "Home"}, {"uuid": "u-home", "password": "x" * 9}):
        ok, error, clean = _use(**fields)
        assert not ok and clean == {}, fields
        assert error[0].isupper() and error[-1] == "." and "x" * 9 not in error
    for action in (["wifi"], {"wifi": 1}, None):                  # must not raise either
        assert IPC.validate_request({"action": action})[1] == IPC.UNKNOWN_ACTION


def test_the_answer_may_be_long_and_the_request_may_not(tmp_path):
    """Sixty networks with non-Latin names are more than 8 KB."""
    networks = [{"ssid": "شبكة" * 4, "signal": 50, "saved": "u" * 36} for _ in range(120)]
    sp, stop, seen = str(tmp_path / "prov.sock"), threading.Event(), []
    t = _run_server(sp, lambda r: seen.append(r) or {"networks": networks}, stop)
    try:
        assert IPC.send_request(sp, {"action": "wifi"}, timeout=5)["networks"] == networks
        assert not IPC.send_request(sp, {"action": "ping", "x": "y" * 9000}, timeout=5)["ok"]
        assert len(seen) == 1
    finally:
        stop.set(); t.join(timeout=3)


def test_no_password_in_the_log(tmp_path, caplog):
    sp, stop = str(tmp_path / "prov.sock"), threading.Event()
    with caplog.at_level("DEBUG", logger=IPC.log.name):
        t = _run_server(sp, lambda r: {}, stop)
        IPC.send_request(sp, {"action": "wifi_use", "ssid": "Cafe",
                              "password": "plum-tea-otter"}, timeout=5)
        IPC.send_request(sp, {"action": "wifi"}, timeout=5)
        stop.set(); t.join(timeout=3)
    assert "Cafe" in caplog.text and "plum-tea-otter" not in caplog.text
    assert [r.levelname for r in caplog.records if "IPC request" in r.message] == [
        "INFO", "DEBUG"]                                          # asked every few seconds
