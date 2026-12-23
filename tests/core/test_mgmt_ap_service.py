# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P2 — management-AP supervisor: strict no-op when disabled (NO reservation),
raises ONLY on the dedicated NIC, refuses uplink/wlan0/absent/busy with NO fallback,
reserves in "ap" mode + releases on disable, is NOT offline-gated, and re-raises a
dropped AP. MockBackend + fake registry; no real networking."""
from __future__ import annotations

import os
import signal
import threading

import pytest

from core import mgmt_ap as cfgmod
from core import mgmt_ap_service as S
from core import provisioning_ipc as ipc
from core import provisioning_net as net
from core.config import Config
from core.mgmt_ap import MGMT_AP_CON_NAME, profile_settings
from core.mgmt_ap_service import MgmtApSupervisor
from core.provisioning_backend import MockBackend
from core.state import VALID_MODES


class FakeReg:
    """Records claims/releases; `busy` forces claim to refuse."""
    def __init__(self, busy=False):
        self.claims = []
        self.releases = []
        self.busy = busy

    def claim(self, iface, run_id, mode="monitor", label=""):
        self.claims.append((iface, run_id, mode, label))
        if self.busy:
            return (False, "held by run xyz")
        return (True, "")

    def release(self, iface, run_id=None):
        self.releases.append((iface, run_id))
        return True


def _cfg(tmp_path):
    cfg = Config(root=tmp_path)
    (tmp_path / "data" / "state").mkdir(parents=True, exist_ok=True)
    return cfg


def _settings(**over):
    s = {"mgmt_ap_enabled": True, "mgmt_ap_ifname": "wlan1", "mgmt_ap_ssid": "Sentinel",
         "mgmt_ap_password": "x" * 12, "mgmt_ap_ip": "10.42.1.1", "mgmt_ap_prefix": 24,
         "mgmt_ap_hidden": False, "mgmt_ap_hostname": "sentinel.local",
         "share_internet": False}
    s.update(over)
    return s


def _sup(tmp_path, settings, *, backend=None, registry=None, present=("wlan1",), **kw):
    be = backend or MockBackend()
    reg = registry if registry is not None else FakeReg()
    sup = MgmtApSupervisor(be, _cfg(tmp_path), settings_fn=lambda: settings,
                           registry=reg, present_fn=lambda: set(present),
                           **{"dns_path": None, **kw})
    return sup, be, reg


# ── disabled = strict no-op, no reservation ─────────────────────────────────────
def test_disabled_is_strict_noop(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_enabled=False))
    snap = sup.step()
    assert snap["enabled"] is False and snap["action"] == "noop"
    assert be.calls == []                      # no network action at all
    assert reg.claims == []                    # NO reservation held while disabled


# ── raises only on the dedicated NIC, reserved in "ap" mode ─────────────────────
def test_enable_raises_on_dongle(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings())
    snap = sup.step()
    assert snap["action"] == "ap_raised" and sup.ap_active is True
    assert "ap_up" in be.names()
    assert reg.claims == [("wlan1", "mgmt-ap", "ap", "management AP")]


def test_ap_is_a_valid_reservation_mode():
    # "ap" must be a representable reservation mode (so the registry preserves it)...
    assert "ap" in VALID_MODES
    # ...but it is NEVER user-selectable via the privileged mode switch.
    from dashboard.interfaces import set_interface_mode
    ok, msg = set_interface_mode("wlan1", "ap")
    assert not ok and "invalid mode" in msg


# ── NOT offline-gated (unlike P1): raises even when fully online ─────────────────
def test_not_offline_gated(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings(), backend=MockBackend(online=True))
    snap = sup.step()
    assert snap["action"] == "ap_raised" and sup.ap_active is True


# ── refusals: NO fallback, nothing reserved ─────────────────────────────────────
def test_refuses_uplink_self_link(tmp_path):
    be = MockBackend(self_link={"wlan1": "wlan1 carries the default route"})
    sup, be, reg = _sup(tmp_path, _settings(), backend=be)
    snap = sup.step()
    assert snap["action"] == "refused_self_link" and not sup.ap_active
    assert "ap_up" not in be.names()
    assert reg.claims == []


def test_refuses_wlan0(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_ifname="wlan0"),
                        present=("wlan0", "wlan1"))
    snap = sup.step()
    assert snap["action"] == "refused_wlan0" and not sup.ap_active
    assert reg.claims == []


def test_refuses_absent_nic(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_ifname="wlan9"),
                        present=("wlan1",))
    snap = sup.step()
    assert snap["action"] == "iface_absent" and not sup.ap_active
    assert "ap_up" not in be.names()
    assert reg.claims == []


def test_refuses_busy_nic(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings(), registry=FakeReg(busy=True))
    snap = sup.step()
    assert snap["action"] == "iface_busy" and not sup.ap_active
    assert "ap_up" not in be.names()


# ── reservation released on disable; AP torn down ───────────────────────────────
def test_disable_tears_down_and_releases(tmp_path):
    settings = _settings()
    sup, be, reg = _sup(tmp_path, settings)
    sup.step()
    assert sup.ap_active is True
    settings["mgmt_ap_enabled"] = False
    snap = sup.step()
    assert snap["action"] == "disabled_teardown" and sup.ap_active is False
    assert "ap_down" in be.names()
    assert reg.releases == [("wlan1", "mgmt-ap")]


# ── supervise: re-raise a dropped AP ────────────────────────────────────────────
def test_re_raises_dropped_ap(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings())
    sup.step()
    assert sup.ap_active is True
    be.ap_active = False                       # simulate the AP dropping underneath us
    snap = sup.step()
    assert snap["action"] == "re_raised" and sup.ap_active is True


def test_holds_while_up(tmp_path):
    sup, be, reg = _sup(tmp_path, _settings())
    sup.step()
    snap = sup.step()
    assert snap["action"] == "holding" and sup.ap_active is True


# ── distinct con-name + subnet from P1 ──────────────────────────────────────────
def test_distinct_con_name_and_subnet_from_p1():
    assert MGMT_AP_CON_NAME != net.AP_CON_NAME
    args = net.build_ap_profile_args(profile_settings(_settings()),
                                     con_name=MGMT_AP_CON_NAME)
    assert args["con_name"] == MGMT_AP_CON_NAME
    # the PSK is an argument in the modify list, never shell-interpolated
    assert "x" * 12 in args["modify"]
    # pinned to a different gateway/subnet than P1's 10.42.0.1/24
    assert "10.42.1.1/24" in args["modify"]


# ── the NIC is the adapter, not the name ────────────────────────────────────────
A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


HOME = {"uuid": "u1", "ssid": "Home", "hidden": False, "bound": True}


@pytest.mark.parametrize("uplink,known,action", [
    ("", [], "ap_raised"), ("", [HOME], "kept_free"), ("eth0", [HOME], "ap_raised")])
def test_pinned_nic_is_found_under_its_new_name(tmp_path, uplink, known, action):
    """Saved as wlan1, it is called wlan0 since this boot. When a saved network needs that
    one, the hotspot may only have it while the Pi is on another."""
    names = {"wlan0": {"mac": A}, "wlan1": {"mac": B}}
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_iface_mac=A), present=names,
                        adapters_fn=lambda: names, now_fn=lambda: 14.0,
                        backend=MockBackend(route=uplink, known=known))
    assert sup.step()["action"] == action
    raised = action == "ap_raised"
    assert [c for c in be.calls if c[0] == "ap_up"] == [("ap_up", "wlan0")] * raised
    assert [c[0] for c in reg.claims] == ["wlan0"] * raised
    assert raised or "saved network Home" in cfgmod.get_status(sup.config)["detail"]


def test_pinned_nic_that_is_unplugged_is_not_replaced_by_its_name(tmp_path):
    names = {"wlan1": {"mac": B}}
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_iface_mac=A), present=names,
                        adapters_fn=lambda: names)
    assert sup.step()["action"] == "iface_absent"
    assert "ap_up" not in be.names() and reg.claims == []


def test_unplugging_the_nic_takes_the_ap_down(tmp_path):
    names = {"wlan1": {"mac": A}}
    sup, be, reg = _sup(tmp_path, _settings(mgmt_ap_iface_mac=A), present=names,
                        adapters_fn=lambda: names)
    sup.step()
    names.clear()
    assert sup.step()["action"] == "iface_absent" and sup.ap_active is False
    assert reg.releases[0] == ("wlan1", "mgmt-ap")
    names["wlan3"] = {"mac": A}                         # plugged in again, new name
    present = {"wlan3"}
    sup._present = lambda: present
    assert sup.step()["action"] == "ap_raised" and ("ap_up", "wlan3") in be.calls


def test_refuses_a_nic_that_carries_the_pis_own_link(tmp_path):
    """Also without a default route: the uplink while it is still connecting."""
    be = MockBackend(client_links={"wlan1": "wlan1 is being used for the Pi's own Wi-Fi link"})
    sup, _, reg = _sup(tmp_path, _settings(), backend=be)
    assert sup.step()["action"] == "refused_client_link"
    assert "ap_up" not in be.names() and reg.claims == []


def test_an_attempt_to_join_a_network_does_not_keep_the_nic_for_ever(tmp_path):
    """Somebody connects the hotspot's NIC by hand, and the network gives it no address."""
    now, be = [0.0], MockBackend()
    be.links = lambda: []
    sup, _, _ = _sup(tmp_path, _settings(), backend=be, now_fn=lambda: now[0])
    sup.step()
    for later in (1000, 300):
        now[0] += later
        assert sup.step()["action"] == "holding"
    be.ap_active, be.client_links = False, {"wlan1": "u-lab"}
    now[0] += S.JOIN_SECONDS - 5
    assert sup.step()["action"] == "refused_client_link"
    now[0] += 5
    assert sup.step()["action"] == "ap_raised"


# ── edits reach the running hotspot ─────────────────────────────────────────────
@pytest.mark.parametrize("edit", [
    {"mgmt_ap_password": "a-new-password"}, {"mgmt_ap_ssid": "Other"},
    {"mgmt_ap_ip": "10.42.7.1"}, {"mgmt_ap_hidden": True}, {"share_internet": True},
    {"mgmt_ap_hostname": "box.local"}])
def test_edit_restarts_the_running_hotspot(tmp_path, edit):
    settings = _settings()
    sup, be, _ = _sup(tmp_path, settings)
    sup.step()
    assert sup.step()["action"] == "holding"
    settings.update(edit)
    assert sup.step()["action"] == "reconfigured"
    names = be.names()
    assert names.count("ap_up") == 2 and "ap_down" in names
    assert sup.step()["action"] == "holding"            # once, not over and over
    assert "a-new-password" not in repr(vars(sup))


# ── really off ──────────────────────────────────────────────────────────────────
def test_hotspot_that_will_not_go_down_is_not_forgotten(tmp_path):
    settings = _settings()
    sup, be, reg = _sup(tmp_path, settings)
    sup.step()
    be.ap_down_ok = False
    for edit in ({"mgmt_ap_password": "a-new-password"}, {"mgmt_ap_enabled": False}):
        settings.update(edit)
        assert sup.step()["action"] == "teardown_failed" and sup.ap_active is True
        st = cfgmod.get_status(sup.config)
        assert (st["state"], st["iface"]) == ("teardown_failed", "wlan1")
    assert reg.releases == []
    be.ap_down_ok = True
    assert sup.step()["action"] == "disabled_teardown" and be.ap_active is False
    st = cfgmod.get_status(sup.config)
    assert (st["state"], st["iface"]) == ("off", "")


def test_a_new_process_goes_on_where_the_last_one_could_not(tmp_path):
    """Switched off, still on the air, and then the service was restarted."""
    settings = _settings()
    sup, be, _ = _sup(tmp_path, settings)
    sup.step()
    be.ap_down_ok = False
    settings["mgmt_ap_enabled"] = False
    sup.step()
    sup, _, _ = _sup(tmp_path, settings, backend=be)
    for _ in range(2):
        assert sup.step()["action"] == "teardown_failed"
        assert cfgmod.get_status(sup.config)["state"] == "teardown_failed"
    be.ap_down_ok = True
    assert sup.step()["action"] == "disabled_teardown" and be.ap_active is False
    assert cfgmod.get_status(sup.config)["state"] == "off"
    asked = list(be.calls)
    assert sup.step()["action"] == "noop" and be.calls == asked


def test_sigterm_takes_the_hotspot_down(tmp_path):
    sup, be, _ = _sup(tmp_path, _settings())
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    stop = threading.Event()

    def term_once_up():
        for _ in range(500):
            if be.ap_active:
                break
            threading.Event().wait(0.01)
        os.kill(os.getpid(), signal.SIGTERM)

    def unhandled(signum, frame):                       # a failure, not the end of the run
        raise AssertionError("SIGTERM would have killed the service")

    try:
        signal.signal(signal.SIGTERM, unhandled)
        ipc.stop_on_signal(stop.set)
        threading.Thread(target=term_once_up, daemon=True).start()
        sup.run(stop, poll_interval=0.02)               # returns instead of dying
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    assert "ap_up" in be.names() and be.ap_active is False


def test_failed_start_is_retried_with_pauses_and_at_once_after_an_edit(tmp_path):
    now = [0.0]
    settings = _settings()
    sup, be, _ = _sup(tmp_path, settings, backend=MockBackend(ap_up_ok=False),
                      now_fn=lambda: now[0])
    assert sup.step()["action"] == "ap_raise_failed"
    assert sup.step()["action"] == "raise_backoff"
    now[0] += S.RAISE_BACKOFF_MAX
    assert sup.step()["action"] == "ap_raise_failed"
    settings["mgmt_ap_ssid"], be.ap_up_ok = "Other", True
    assert sup.step()["action"] == "ap_raised"


# ── before the first client: the DNS entry and the limits ───────────────────────
def test_dns_and_limits_are_set_before_the_ap_rises(tmp_path):
    conf = tmp_path / "sentinel-mgmt.conf"

    class Order(MockBackend):
        def ap_up(self, settings):
            self.seen = conf.read_text() if conf.exists() else ""
            return super().ap_up(settings)

    be = Order(ap_up_ok=False)
    sup, _, _ = _sup(tmp_path, _settings(), backend=be, dns_path=str(conf))
    sup.step()
    assert "address=/sentinel.local/10.42.1.1" in be.seen
    names = be.names()
    assert names.index("set_limits") < names.index("ap_up") < names.index("lift_limits")
    assert not conf.exists()                            # a failed AP leaves none behind


@pytest.mark.parametrize("then", ["refused", "switched off", "the service ends"])
def test_a_failed_start_that_cannot_be_undone_is_not_forgotten(tmp_path, then):
    """NetworkManager does not answer, so the hotspot may still come up. Its limits stay
    until it is down for certain."""
    settings, now, over = _settings(), [0.0], threading.Event()
    be = MockBackend(ap_up_ok=False, ap_down_ok=False)
    sup, _, reg = _sup(tmp_path, settings, backend=be, now_fn=lambda: now[0])
    assert sup.step()["action"] == "ap_raise_failed" and reg.releases == [("wlan1", "mgmt-ap")]
    now[0], be.self_link = 60.0, {"wlan1": "it cannot be checked"}
    settings["mgmt_ap_enabled"] = then != "switched off"
    sup.step()
    st = cfgmod.get_status(sup.config)
    assert (st["state"], st["iface"]) == (
        ("teardown_failed", "wlan1") if then == "switched off" else ("down", ""))
    assert "lift_limits" not in be.names()
    be.ap_down_ok = True
    if then == "the service ends":
        over.set()
        sup.run(over)
    else:
        sup.step()
    assert be.names()[-2:] == ["ap_down", "lift_limits"]
    asked = be.names().count("ap_down")
    sup.step()
    assert be.names().count("ap_down") == asked         # once, not over and over


@pytest.mark.parametrize("share", [False, True])
def test_limits_follow_the_hotspot_with_and_without_sharing(tmp_path, share):
    settings = _settings(share_internet=share)
    sup, be, _ = _sup(tmp_path, settings)
    sup.step()
    settings["mgmt_ap_ip"] = "10.42.7.1"
    sup.step()
    assert [c for c in be.calls if c[0] in ("set_limits", "lift_limits", "ap_up")] == [
        ("set_limits", "wlan1", "10.42.1.1", share), ("ap_up", "wlan1"), ("lift_limits",),
        ("set_limits", "wlan1", "10.42.7.1", share), ("ap_up", "wlan1")]
    settings["mgmt_ap_enabled"] = False
    sup.step()
    assert be.names()[-1] == "lift_limits"


@pytest.mark.parametrize("share", [False, True])
def test_hotspot_without_the_limits_is_up_but_says_so(tmp_path, share):
    """No nft on the Pi: the hotspot may be the owner's only way in, so it stays, but
    "HOTSPOT UP" alone would hide who can reach the dashboard and where its devices get."""
    now, works = [0.0], []

    class NoNft(MockBackend):
        def set_limits(self, *args):
            super().set_limits(*args)
            return bool(works)

    sup, be, _ = _sup(tmp_path, _settings(share_internet=share), backend=NoNft(),
                      now_fn=lambda: now[0])
    assert sup.step()["action"] == "ap_raised"
    st = cfgmod.get_status(sup.config)
    assert st["state"] == "up" and "could not be set" in st["warning"]
    assert ("behind it" in st["warning"]) is not share          # with sharing, that is wanted
    works.append(True)
    now[0] += 30
    sup.step()
    assert be.names().count("set_limits") == 1                  # not every five seconds
    now[0] += 31
    assert sup.step()["action"] == "holding"
    assert cfgmod.get_status(sup.config)["warning"] == ""


# ── what the settings page is told ──────────────────────────────────────────────
def test_status_says_why_and_nothing_is_written_while_off(tmp_path):
    settings = _settings(mgmt_ap_enabled=False)
    sup, be, _ = _sup(tmp_path, settings)
    sup.step()
    assert not cfgmod.status_path(sup.config).exists()
    settings["mgmt_ap_enabled"] = True
    be.self_link["wlan1"] = "wlan1 carries the default route"
    sup.step()
    st = cfgmod.get_status(sup.config)
    assert st["state"] == "down" and "default route" in st["detail"] and st["iface"] == ""
    be.self_link.clear()
    sup.step()
    st = cfgmod.get_status(sup.config)
    assert st["state"] == "up" and st["iface"] == "wlan1"
    settings["mgmt_ap_enabled"] = False
    sup.step()
    st = cfgmod.get_status(sup.config)
    assert st["state"] == "off" and st["iface"] == ""


def test_status_left_by_a_power_cut_is_corrected(tmp_path):
    cfgmod.set_status(_cfg(tmp_path), "up", "on wlan1")
    sup, be, _ = _sup(tmp_path, _settings(mgmt_ap_enabled=False))
    sup.step()
    assert cfgmod.get_status(sup.config)["state"] == "off" and be.calls == []
