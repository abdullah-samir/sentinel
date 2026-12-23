# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — root service IPC dispatch. MockBackend + synchronous spawn + fake join;
no sockets, no nmcli, no captive-DNS writes to the real system (tmp path).
"""
from __future__ import annotations

import os
import signal
import threading

import pytest

from core.config import Config
from core import provisioning as prov
from core import provisioning_ipc as ipc
from core import provisioning_state as pstate
from core.provisioning_backend import JoinResult, MockBackend
from core.provisioning_join import attempt_join
from core.provisioning_service import ProvisioningService


def _cfg(tmp_path):
    cfg = Config(root=tmp_path)
    (tmp_path / "data" / "state").mkdir(parents=True, exist_ok=True)
    return cfg


def _svc(tmp_path, join_fn=None, backend=None, **settings):
    cfg = _cfg(tmp_path)
    # join and rescan are refused while the master switch is off, so it is on here
    s = dict(prov.DEFAULTS, **{"provisioning_enabled": True, **settings})
    be = backend or MockBackend()
    # synchronous spawn so handle() completes the worker inline; captive path in tmp
    svc = ProvisioningService(
        cfg, backend=be, settings_fn=lambda: s, spawn_fn=lambda fn, *a: fn(*a),
        join_fn=join_fn or (lambda *a, **k: {"kind": pstate.OK}),
        captive_dns_path=str(tmp_path / "captive.conf"))
    return svc, be, cfg


def test_ping_and_status(tmp_path):
    svc, _, cfg = _svc(tmp_path)
    assert svc.handle({"action": "ping"}) == {"ok": True}
    pstate.set_last_result(cfg, pstate.WRONG_CRED, "X", "nope")
    pstate.set_networks(cfg, [{"ssid": "A"}])
    st = svc.handle({"action": "status"})
    assert st["ok"] and st["result"]["ssid"] == "X" and st["networks"] == [{"ssid": "A"}]


def test_join_dispatch_calls_join_fn_and_acks(tmp_path):
    seen = {}

    def fake_join(backend, settings, ssid, password, config, **kw):
        seen["ssid"] = ssid
        seen["password"] = password
        return {"kind": pstate.OK}

    svc, be, _ = _svc(tmp_path, join_fn=fake_join)
    resp = svc.handle({"action": "join", "ssid": "Home", "password": "secret-1234"})
    assert resp == {"ok": True, "state": "attempting"}
    assert seen == {"ssid": "Home", "password": "secret-1234"}
    # success -> AP reflected down
    assert svc.monitor.ap_active is False


def test_join_failure_reflects_ap_up(tmp_path):
    svc, be, _ = _svc(tmp_path, join_fn=lambda *a, **k: {"kind": pstate.WRONG_CRED})
    svc.handle({"action": "join", "ssid": "Home", "password": "secret-1234"})
    assert svc.monitor.ap_active is True            # join re-raised the AP


def test_rescan_cycles_ap_and_caches(tmp_path):
    be = MockBackend(scan_networks=[{"ssid": "Seen", "signal": 50,
                                     "security": "WPA2", "in_use": False}])
    svc, _, cfg = _svc(tmp_path, backend=be)
    resp = svc.handle({"action": "rescan"})
    assert resp == {"ok": True, "state": "rescanning"}
    names = be.names()
    assert "ap_down" in names and "scan" in names and "ap_up" in names
    assert pstate.get_networks(cfg)["networks"][0]["ssid"] == "Seen"


def test_unknown_action(tmp_path):
    svc, _, _ = _svc(tmp_path)
    assert svc.handle({"action": "frobnicate"})["ok"] is False


# ── the switch, the adapter, one job at a time ──────────────────────────────────
@pytest.mark.parametrize("req", [{"action": "join", "ssid": "Home", "password": ""},
                                 {"action": "rescan"}])
def test_nothing_is_touched_while_switched_off(tmp_path, req):
    joined = []
    svc, be, _ = _svc(tmp_path, provisioning_enabled=False,
                      join_fn=lambda *a, **k: joined.append(a))
    resp = svc.handle(req)
    assert resp["ok"] is False and "switched off" in resp["error"]
    assert be.calls == [] and joined == []


def test_uplink_adapter_is_left_alone_when_no_hotspot_is_up(tmp_path):
    joined = []
    be = MockBackend(self_link={"wlan0": "wlan0 carries the default route"})
    svc, _, cfg = _svc(tmp_path, backend=be, join_fn=lambda *a, **k: joined.append(a))
    svc.handle({"action": "join", "ssid": "Home", "password": ""})
    svc.handle({"action": "rescan"})
    assert joined == [] and "ap_down" not in be.names() and "ap_up" not in be.names()
    assert "default route" in pstate.get_last_result(cfg)["message"]


def test_second_request_is_refused_while_one_runs(tmp_path):
    answers = []

    def slow_join(*a, **k):
        answers.append(svc.handle({"action": "rescan"}))      # arrives in the middle
        return {"kind": pstate.OK}

    svc, be, _ = _svc(tmp_path, join_fn=slow_join)
    assert svc.handle({"action": "join", "ssid": "Home", "password": ""})["ok"] is True
    assert answers[0]["ok"] is False and "still running" in answers[0]["error"]
    assert "scan" not in be.names()
    assert svc.handle({"action": "rescan"})["ok"] is True      # free again afterwards


def test_a_crashing_join_frees_the_radio_and_brings_the_hotspot_back(tmp_path):
    def boom(*a, **k):
        raise OSError("nmcli is gone")

    svc, be, _ = _svc(tmp_path, join_fn=boom)
    with pytest.raises(OSError):
        svc.handle({"action": "join", "ssid": "Home", "password": ""})
    assert svc.monitor.ap_active is True and svc.monitor._paused is False
    assert svc.handle({"action": "rescan"})["ok"] is True


def test_hidden_flag_reaches_the_join(tmp_path):
    seen = []
    svc, _, _ = _svc(tmp_path, join_fn=lambda *a, **k: seen.append(k) or {"kind": pstate.OK})
    svc.handle({"action": "join", "ssid": "Home", "password": "", "hidden": True})
    assert [k["hidden"] for k in seen] == [True]


# ── never neither internet nor hotspot ─────────────────────────────────────────
def test_hotspot_that_did_not_come_back_after_a_join_is_not_reported_up(tmp_path):
    be = MockBackend(online=False, ap_up_ok=False)
    svc, _, cfg = _svc(tmp_path, backend=be,
                       join_fn=lambda *a, **k: {"kind": pstate.WRONG_CRED})
    svc.monitor.set_ap_active(True)
    svc.handle({"action": "join", "ssid": "Home", "password": "secret-1234"})
    assert svc.monitor.ap_active is False
    assert pstate.get_phase(cfg)["phase"] == "no_hotspot"
    be.ap_up_ok = True                              # NetworkManager recovers
    svc.monitor._next_raise = 0.0                   # the short pause is over
    assert svc.monitor.step()["action"] == "ap_raised"     # no new grace period first


def test_hotspot_returns_to_an_adapter_that_was_only_lent(tmp_path):
    """A join that failed has left a link without internet on the hotspot's adapter. The
    usual rule spares an adapter with a link, but this one had the hotspot before."""
    def join(be, *a, **k):
        be.ap_active, be.client_links = False, {"wlan0": "u-new"}
        be.self_link = {"wlan0": "wlan0 carries the default route"}
        return {"kind": pstate.NO_INTERNET}

    be = MockBackend(online=False)
    svc, _, _ = _svc(tmp_path, backend=be, join_fn=join, grace_seconds=0)
    assert svc.monitor.step()["action"] == "ap_raised"
    svc.handle({"action": "join", "ssid": "Home", "password": "secret-1234"})
    assert be.ap_active and svc.monitor.step()["action"] == "offline_ap_up"


def test_every_name_leads_to_the_setup_page_again_after_a_join_that_failed(tmp_path):
    """The hotspot has a new dnsmasq then, which reads its directory once, at its start."""
    conf, knows = tmp_path / "captive.conf", []

    class Dns(MockBackend):
        def ap_up(self, settings):
            knows.append(conf.exists() and "address=/#/10.42.0.1" in conf.read_text())
            return super().ap_up(settings)

    be = Dns(online=False, join_results=[JoinResult(rc=4, reason="no")])
    svc, _, cfg = _svc(tmp_path, backend=be, join_fn=attempt_join, grace_seconds=0)
    svc.monitor.step()
    svc.handle({"action": "join", "ssid": "Home", "password": "secret-1234"})
    assert knows == [True, True] and be.ap_active and not conf.exists()
    phase = pstate.get_phase(cfg)
    assert (phase["phase"], phase["iface"]) == ("ap_up", "wlan0")


def test_rescan_reports_a_hotspot_that_did_not_come_back(tmp_path):
    be = MockBackend(online=False, ap_up_ok=False)
    svc, _, _ = _svc(tmp_path, backend=be)
    svc.monitor.set_ap_active(True)
    svc.handle({"action": "rescan"})
    assert svc.monitor.ap_active is False


def test_empty_rescan_keeps_the_list_the_portal_has(tmp_path):
    svc, _, cfg = _svc(tmp_path, backend=MockBackend(scan_networks=[]))
    pstate.set_networks(cfg, [{"ssid": "Seen"}])
    svc.handle({"action": "rescan"})
    assert pstate.get_networks(cfg)["networks"] == [{"ssid": "Seen"}]


# ── systemctl stop ──────────────────────────────────────────────────────────────
@pytest.fixture
def keep_signal_handlers():
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}

    def unhandled(signum, frame):              # a failure, not the end of the test run
        raise AssertionError("SIGTERM would have killed the service")

    signal.signal(signal.SIGTERM, unhandled)
    yield
    for s, h in old.items():
        signal.signal(s, h)


def test_sigterm_takes_the_hotspot_down(tmp_path, keep_signal_handlers):
    be = MockBackend(online=False)
    svc, _, _ = _svc(tmp_path, backend=be, grace_seconds=0)
    ipc.stop_on_signal(svc.stop)

    def term_once_up():
        for _ in range(500):
            if be.ap_active:
                break
            threading.Event().wait(0.01)
        os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=term_once_up, daemon=True).start()
    svc.run(socket_path=str(tmp_path / "p.sock"), poll_interval=0.02)   # returns, not dies
    assert "ap_up" in be.names() and be.ap_active is False
    assert svc.monitor.ap_active is False
