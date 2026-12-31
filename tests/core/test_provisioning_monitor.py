# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — monitor service: no-op when disabled, grace, hysteresis, flapping,
disable-teardown, self-link refusal, reservation. Fake clock + MockBackend; no net.

The first step() each test establishes offline_since; grace is measured from there.
"""
from __future__ import annotations

import threading

import pytest

from core import provisioning_monitor as M
from core import provisioning_state as pstate
from core.config import Config
from core.provisioning_backend import MockBackend
from core.provisioning_monitor import ProvisioningMonitor
from tests.core.iw_world import CHIP, NANO, STICK_24, World


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t
    def tick(self, dt): self.t += dt


def _cfg(tmp_path):
    cfg = Config(root=tmp_path)
    (tmp_path / "data" / "state").mkdir(parents=True, exist_ok=True)
    return cfg


def _mon(tmp_path, settings, backend=None, registry=None, stable=8.0):
    be = backend or MockBackend()
    clk = Clock()
    mon = ProvisioningMonitor(be, _cfg(tmp_path), settings_fn=lambda: settings,
                              now_fn=clk, registry=registry,
                              stable_online_seconds=stable)
    return mon, be, clk


def _settings(**over):
    s = {"provisioning_enabled": True, "ap_ifname": "wlan0", "grace_seconds": 45,
         "ap_ssid": "Sentinel-Setup", "ap_password": "x" * 10, "ap_ip": "10.42.0.1",
         "ap_prefix": 24}
    s.update(over)
    return s


def test_strict_noop_when_disabled(tmp_path):
    mon, be, _ = _mon(tmp_path, _settings(provisioning_enabled=False))
    snap = mon.step()
    assert snap["enabled"] is False and snap["action"] == "noop"
    assert be.calls == []                      # NO network action — not even a probe


def test_grace_before_ap_rises(tmp_path):
    mon, be, clk = _mon(tmp_path, _settings(grace_seconds=45),
                        MockBackend(full=False, probe_ok=False))
    assert mon.step()["action"] == "offline_grace" and not mon.ap_active  # sets t0
    clk.tick(44)
    assert mon.step()["action"] == "offline_grace" and not mon.ap_active
    clk.tick(2)                                # now > 45s offline
    assert mon.step()["action"] == "ap_raised" and mon.ap_active is True
    assert "ap_up" in be.names()


def test_hysteresis_teardown_only_after_stable_online(tmp_path):
    be = MockBackend(online=False)
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=1), be, stable=8.0)
    mon.step(); clk.tick(2); mon.step()        # AP up (offline past grace)
    assert mon.ap_active is True
    be.online = True
    assert mon.step()["action"] == "online_settling" and mon.ap_active is True
    clk.tick(5)
    assert mon.step()["action"] == "online_settling" and mon.ap_active is True
    clk.tick(5)                                # > 8s stable online
    assert mon.step()["action"] == "online_teardown" and mon.ap_active is False
    assert "ap_down" in be.names()


def test_flapping_online_does_not_flap_ap(tmp_path):
    be = MockBackend(online=False)
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=45), be)
    mon.step()                                 # offline t0
    clk.tick(44); be.online = True; mon.step()  # blip online before grace elapses
    clk.tick(2); be.online = False
    snap = mon.step()                          # offline_since reset -> grace restarts
    assert not mon.ap_active and snap["action"] == "offline_grace"


def test_disable_tears_down_running_ap(tmp_path):
    be = MockBackend(online=False)
    settings = _settings(grace_seconds=1)
    mon, _, clk = _mon(tmp_path, settings, be)
    mon.step(); clk.tick(2); mon.step()
    assert mon.ap_active is True
    settings["provisioning_enabled"] = False
    snap = mon.step()
    assert snap["action"] == "disabled_teardown" and mon.ap_active is False
    assert "ap_down" in be.names()


def test_refuses_ap_on_self_link_interface(tmp_path):
    be = MockBackend(online=False, self_link={"wlan0": "wlan0 carries the default route"})
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=1), be)
    mon.step(); clk.tick(2)
    assert mon.step()["action"] == "refused_self_link" and not mon.ap_active
    assert "ap_up" not in be.names()


def test_reservation_busy_blocks_ap(tmp_path):
    be = MockBackend(online=False)

    class BusyReg:
        def claim(self, *a, **k): return (False, "held by run xyz")
        def release(self, *a, **k): return True

    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=1), be, registry=BusyReg())
    mon.step(); clk.tick(2)
    assert mon.step()["action"] == "iface_busy" and not mon.ap_active
    assert "ap_up" not in be.names()


# ── never neither internet nor hotspot ─────────────────────────────────────────
class Reg:
    def __init__(self, busy=()): self.held, self.busy = set(), set(busy)
    def claim(self, i, *a, **k):
        if i in self.busy: return (False, f"{i} is busy")
        self.held.add(i); return (True, "")
    def release(self, i, *a): self.held.discard(i); return True


def _up(tmp_path, backend=None, registry=None, **over):
    """A monitor whose AP is up after a grace period of 1 s."""
    be = backend or MockBackend(online=False)
    settings = _settings(grace_seconds=1, **over)
    mon, _, clk = _mon(tmp_path, settings, be, registry=registry)
    mon.step(); clk.tick(2)
    assert mon.step()["action"] == "ap_raised"
    return mon, be, clk, settings


def test_ap_that_vanished_is_raised_again_at_once(tmp_path):
    mon, be, clk, _ = _up(tmp_path)
    be.ap_active = False                       # NetworkManager restarted, say
    assert mon.step()["action"] == "re_raised" and be.ap_active is True


def test_failed_reraise_is_retried_without_a_new_grace_period(tmp_path):
    mon, be, clk, _ = _up(tmp_path)
    be.ap_active, be.ap_up_ok = False, False
    assert mon.step()["action"] == "ap_raise_failed" and mon.ap_active is False
    assert mon.step()["action"] == "raise_backoff"          # not every 5 seconds
    be.ap_up_ok = True
    clk.tick(M.RAISE_BACKOFF_MAX)
    assert mon.step()["action"] == "ap_raised"


def test_dead_ap_is_noticed_for_as_long_as_it_takes(tmp_path):
    """The reported failure: an hour of 'offline_ap_up' with no AP on the air."""
    mon, be, clk, _ = _up(tmp_path)
    be.ap_active, be.ap_up_ok = False, False
    tries = be.names().count("ap_up")
    for _ in range(720):
        clk.tick(5)
        assert mon.step()["action"] != "offline_ap_up"
    assert be.names().count("ap_up") - tries >= 50           # about once a minute


HOME = {"uuid": "u-home", "ssid": "Home", "hidden": False}
AIR = [{"ssid": "Home", "signal": 60, "security": "WPA2"}]


def test_ap_makes_way_for_a_known_network(tmp_path):
    reg = Reg()
    mon, be, clk, _ = _up(tmp_path, MockBackend(online=False, known=[HOME], scan_networks=AIR),
                          reg)
    clk.tick(M.RETRY_SAVED_SECONDS - 1)
    assert mon.step()["action"] == "offline_ap_up"
    clk.tick(1)
    assert mon.step()["action"] == "retry_saved" and be.ap_active is False
    assert ("connect", "u-home", "wlan0") in be.calls
    assert pstate.get_phase(mon.config)["phase"] == "retrying"
    assert reg.held == {"wlan0"}                             # no scan may take it meanwhile
    be.online = True                                         # the router is back
    clk.tick(5)
    assert mon.step()["action"] == "online_idle"
    assert reg.held == set() and be.ap_active is False


def test_ap_returns_when_no_known_network_came(tmp_path):
    mon, be, clk, _ = _up(tmp_path, MockBackend(online=False, known=[HOME]))
    clk.tick(M.RETRY_SAVED_SECONDS)
    mon.step()                                               # the scan heard nothing at all
    clk.tick(M.RETRY_WINDOW_SECONDS - 1)
    assert mon.step()["action"] == "retry_waiting" and not mon.ap_active
    clk.tick(1)
    assert mon.step()["action"] == "ap_raised"
    clk.tick(5)                                              # and stays for a full turn
    assert mon.step()["action"] == "offline_ap_up"


def test_ap_is_back_at_once_when_no_known_network_is_in_range(tmp_path):
    be = MockBackend(online=False, known=[HOME], scan_networks=[{"ssid": "Neighbour"}])
    mon, _, clk, _ = _up(tmp_path, be)
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "retry_in_vain" and be.ap_active is True
    assert "connect" not in be.names()
    be.known = [dict(HOME, hidden=True)]                     # no scan shows that one
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "retry_saved" and "connect" in be.names()


def test_ap_stays_without_a_known_network_and_longer_with_a_phone_on_it(tmp_path):
    mon, be, clk, _ = _up(tmp_path)                          # nothing saved: no use
    clk.tick(10 * M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "offline_ap_up"
    be.known, be.clients = [HOME], 1
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "offline_ap_up"           # somebody is typing
    clk.tick(M.RETRY_SAVED_BUSY_SECONDS)
    be.ssh_on = {"wlan0"}
    assert mon.step()["action"] == "offline_ap_up"           # or works on the Pi over it
    be.ssh_on = set()
    assert mon.step()["action"] == "retry_saved"             # but not for ever


def test_phones_are_counted_where_the_hotspot_is(tmp_path):
    be = MockBackend(online=False, spare=["wlan2"], ap_up_bad={"wlan0"}, known=[HOME])
    asked = []
    be.ap_clients = lambda ifn: asked.append(ifn) or 1
    mon, _, clk, _ = _up(tmp_path, be)
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "offline_ap_up" and asked == ["wlan2"]


def test_when_the_chosen_one_fails_the_least_capable_other_one_helps(tmp_path, monkeypatch):
    """NetworkManager names the built-in chip first; that one stays free to look on 5 GHz."""
    pi = World(tmp_path, monkeypatch)
    for iface, model in (("wlan0", STICK_24), ("wlan1", CHIP), ("wlan2", STICK_24),
                         ("wlan3", NANO)):
        pi.plug(iface, model)
    be = MockBackend(online=False, spare=["wlan1", "wlan3", "wlan2"], ap_up_bad={"wlan0"})
    _up(tmp_path, be)
    assert [c for c in be.calls if c[0] == "ap_up"] == [("ap_up", "wlan0"), ("ap_up", "wlan2")]


def _aside(tmp_path, **over):
    """The AP has stepped aside, and the adapter is on the known network by now."""
    be = MockBackend(online=False, known=[HOME], scan_networks=AIR, **over)
    mon, _, clk, _ = _up(tmp_path, be)
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "retry_saved"
    be.client_links = {"wlan0": "u-home"}
    be.self_link = {"wlan0": "wlan0 carries the default route"}
    clk.tick(M.RETRY_WINDOW_SECONDS)
    return mon, be, clk


def test_ap_takes_its_adapter_back_from_a_network_without_internet(tmp_path):
    mon, be, _ = _aside(tmp_path, spare=["wlan0", "wlan2"])
    assert mon.step()["action"] == "ap_raised"
    assert [c for c in be.calls if c[0] == "ap_up"] == [("ap_up", "wlan0")] * 2


def test_ap_leaves_its_adapter_to_a_link_somebody_uses(tmp_path):
    mon, be, clk = _aside(tmp_path)
    be.ssh_on = {"wlan0"}
    assert mon.step()["action"] == "refused_self_link"
    be.ssh_on, be.open_connections = set(), {"wlan0": {"to the internet"}}
    clk.tick(M.RAISE_BACKOFF_MAX)
    assert mon.step()["action"] == "refused_self_link"
    assert be.names().count("ap_up") == 1 and "test address" in \
        pstate.get_phase(mon.config)["detail"]
    be.sign_in_page = True                    # it answers in the name of every address
    clk.tick(M.RAISE_BACKOFF_MAX)
    assert mon.step()["action"] == "ap_raised"


def test_link_is_joined_again_when_the_ap_did_not_start_in_its_place(tmp_path):
    mon, be, clk = _aside(tmp_path)
    be.ap_up_ok = False
    be.calls.clear()
    for _ in range(5):
        clk.tick(M.RAISE_BACKOFF_MAX)
        last = mon.step()["action"]
    tries = [c[0] for c in be.calls if c[0] in ("ap_up", "connect")]
    assert tries == ["ap_up", "connect"] * 3 and last == "refused_self_link"


def test_somebody_connecting_the_adapter_by_hand_is_not_disturbed(tmp_path):
    mon, be, clk, _ = _up(tmp_path)
    be.ap_active = False                                     # nmcli took it for that
    be.client_links = {"wlan0": "u-lab"}
    be.self_link = {"wlan0": "wlan0 carries the default route"}
    assert mon.step()["action"] == "displaced"
    for _ in range(100):
        clk.tick(5)
        mon.step()
    assert be.names().count("ap_up") == 1


def _two_links(tmp_path, **over):
    """The cable has the default route and does not answer the probe; the Wi-Fi does."""
    be = MockBackend(online=False, client_links={"eth0": "u-cable", "wlan0": "u-home"},
                     online_via={"wlan0"}, self_link={"eth0": "eth0 carries the default route"},
                     **over)
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=10), be)
    mon.step()
    return mon, be, clk


def test_another_link_with_internet_is_used(tmp_path):
    mon, be, clk = _two_links(tmp_path, open_connections={"eth0": {"dead by now"}})
    assert mon.step()["action"] == "offline_grace" and be.preferred == ""
    clk.tick(11)
    assert mon.step()["action"] == "other_link" and be.preferred == "wlan0"
    clk.tick(5)
    assert mon.step()["action"] == "online_idle" and "ap_up" not in be.names()


def test_a_line_that_works_except_for_the_test_address_stays_the_first(tmp_path):
    """Whoever reaches the Pi over it would lose it with another default route."""
    mon, be, clk = _two_links(tmp_path)
    be.open_connections = {"eth0": {"the tunnel"}}
    for _ in range(100):
        clk.tick(5)
        mon.step()
    assert be.preferred == "" and "ap_up" not in be.names()      # and the Wi-Fi is kept
    assert "test address" in pstate.get_phase(mon.config)["detail"]
    be.sign_in_page = True                    # then a connection proves nothing
    clk.tick(M.RAISE_BACKOFF_MAX)
    assert mon.step()["action"] == "other_link" and be.preferred == "wlan0"


def test_another_adapter_steps_in(tmp_path):
    cases = [
        dict(backend=MockBackend(online=False, spare=["wlan0", "wlan2"],
                                 self_link={"wlan0": "carries the default route"})),
        dict(backend=MockBackend(online=False, spare=["wlan2"], ap_up_bad={"wlan0"})),
        dict(backend=MockBackend(online=False, spare=["wlan2"]), registry=Reg(["wlan0"])),
        dict(backend=MockBackend(online=False, spare=["wlan2"]),
             ap_iface_mac="02:00:00:00:00:99"),              # the chosen one is unplugged
    ]
    for case in cases:
        mon, be, _, _ = _up(tmp_path, **case)
        assert [c[1] for c in be.calls if c[0] == "ap_up"][-1] == "wlan2", case
        assert mon.live_settings()["ap_ifname"] == "wlan2"   # where a join has to happen


def test_spare_adapter_with_a_link_of_its_own_is_left_alone(tmp_path):
    be = MockBackend(online=False, spare=["wlan2"], ap_up_bad={"wlan0"},
                     client_links={"wlan2": "u-lab"})
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=1), be)
    mon.step(); clk.tick(2)
    assert mon.step()["action"] == "ap_raise_failed"
    assert ("ap_up", "wlan2") not in be.calls


@pytest.mark.parametrize("spare,bad,tried", [
    (["wlan2"], set(), ["wlan2"]), (["wlan2"], {"wlan2"}, ["wlan2", "wlan0"]),
    ([], set(), ["wlan0"])])
def test_a_link_beside_the_uplink_ends_only_when_no_other_adapter_is_free(tmp_path, spare, bad,
                                                                         tried):
    """The cable has the default route, and the chosen adapter is on a second network."""
    be = MockBackend(online=False, spare=["wlan0", *spare], ap_up_bad=bad,
                     client_links={"eth0": "u-cable", "wlan0": "u-lab"},
                     self_link={"eth0": "eth0 carries the default route"})
    _up(tmp_path, be)
    assert [c[1] for c in be.calls if c[0] == "ap_up"] == tried


def test_only_the_hotspots_own_phones_reach_the_setup_page(tmp_path):
    be = MockBackend(online=False, spare=["wlan2"], ap_up_bad={"wlan0"})
    mon, _, _, settings = _up(tmp_path, be, ap_ip="10.42.9.1")
    settings["provisioning_enabled"] = False
    mon.step()
    assert [c for c in be.calls if c[0] in ("set_limits", "lift_limits", "ap_up", "ap_down")] == [
        ("set_limits", "wlan0", "10.42.9.1", True), ("ap_up", "wlan0"),
        ("ap_down",), ("lift_limits",),
        ("set_limits", "wlan2", "10.42.9.1", True), ("ap_up", "wlan2"),
        ("ap_down",), ("lift_limits",)]


@pytest.mark.parametrize("then", ["online", "switched off", "the service ends"])
def test_a_failed_start_that_cannot_be_undone_is_not_forgotten(tmp_path, then):
    """NetworkManager does not answer, so the hotspot may still come up. Its limits stay
    until it is down for certain."""
    settings, over = _settings(grace_seconds=0), threading.Event()
    be = MockBackend(online=False, ap_up_ok=False, ap_down_ok=False)
    mon, _, clk = _mon(tmp_path, settings, be)
    assert mon.step()["action"] == "ap_raise_failed"
    be.online, settings["provisioning_enabled"] = then == "online", then != "switched off"
    mon.step()
    clk.tick(10)
    mon.step()
    phase = pstate.get_phase(mon.config)
    assert (phase["phase"], phase["iface"]) == (
        ("no_hotspot", "") if then == "the service ends" else ("teardown_failed", "wlan0"))
    assert "lift_limits" not in be.names()
    be.ap_down_ok = True
    if then == "the service ends":
        over.set()
        mon.run(over)
    else:
        mon.step()
    assert be.names()[-2:] == ["ap_down", "lift_limits"]
    settings["provisioning_enabled"], asked = False, len(be.calls)
    mon.step()
    assert len(be.calls) == asked                       # once, not over and over


def test_chosen_adapter_is_found_under_its_new_name(tmp_path):
    mac = "02:00:00:00:00:0b"
    be = MockBackend(online=False)
    mon = ProvisioningMonitor(be, _cfg(tmp_path), now_fn=Clock(),
                              settings_fn=lambda: _settings(grace_seconds=0, ap_ifname="wlan0",
                                                            ap_iface_mac=mac),
                              adapters_fn=lambda: {"wlan0": {"mac": "02:00:00:00:00:0a"},
                                                   "wlan2": {"mac": mac}})
    assert mon.step()["action"] == "ap_raised"
    assert ("ap_up", "wlan2") in be.calls


# ── what the portal and Settings are told ──────────────────────────────────────
def test_reason_for_no_hotspot_is_recorded_and_cleared(tmp_path):
    be = MockBackend(online=False, self_link={"wlan0": "wlan0 carries the default route"})
    mon, _, clk = _mon(tmp_path, _settings(grace_seconds=1), be)
    mon.step(); clk.tick(2); mon.step()
    phase = pstate.get_phase(mon.config)
    assert phase["phase"] == "no_hotspot" and "default route" in phase["detail"]
    be.online = True
    mon.step()
    assert pstate.get_phase(mon.config)["phase"] == "online"


@pytest.mark.parametrize("on,online,phase", [
    (True, True, "online"), (True, False, "idle"), (False, None, "idle")])
def test_what_an_earlier_run_said_is_corrected_at_the_start(tmp_path, on, online, phase):
    """A power cut in the field, with the hotspot up. The next start is at home."""
    pstate.set_phase(_cfg(tmp_path), "ap_up", "AP on wlan0")
    mon, _, _ = _mon(tmp_path, _settings(provisioning_enabled=on), MockBackend(online=online))
    mon.step()
    assert pstate.get_phase(mon.config)["phase"] == phase


def test_nothing_is_written_while_the_feature_was_never_on(tmp_path):
    mon, _, _ = _mon(tmp_path, _settings(provisioning_enabled=False))
    mon.step()
    assert list((tmp_path / "data" / "state").iterdir()) == []


# ── edits, stop, DNS order ─────────────────────────────────────────────────────
def test_edits_reach_a_running_ap(tmp_path):
    mon, be, clk, settings = _up(tmp_path)
    settings["grace_seconds"] = 99                           # nothing the AP is made of
    assert mon.step()["action"] == "offline_ap_up"
    settings["ap_password"] = "a-new-password"
    assert mon.step()["action"] == "reconfigured"
    assert mon.step()["action"] == "offline_ap_up"
    assert "a-new-password" not in repr(vars(mon))


def test_an_ap_that_will_not_go_down_is_not_forgotten(tmp_path):
    def told():
        phase = pstate.get_phase(mon.config)
        return phase["phase"], phase["iface"]

    reg = Reg()
    mon, be, clk, settings = _up(tmp_path, registry=reg)
    assert told() == ("ap_up", "wlan0")
    be.online, be.ap_down_ok = True, False
    mon.step()
    clk.tick(10)
    assert mon.step()["action"] == "teardown_failed" and told() == ("teardown_failed", "wlan0")
    settings["provisioning_enabled"] = False
    assert mon.step()["action"] == "teardown_failed" and told() == ("teardown_failed", "wlan0")
    assert mon.ap_active is True and reg.held == {"wlan0"}
    be.ap_down_ok = True
    assert mon.step()["action"] == "disabled_teardown" and be.ap_active is False
    assert told() == ("idle", "")


def test_a_new_process_goes_on_where_the_last_one_could_not(tmp_path):
    """Switched off, still on the air, and then the service was restarted."""
    mon, be, _, settings = _up(tmp_path)
    be.ap_down_ok = False
    settings["provisioning_enabled"] = False
    mon.step()
    mon, _, _ = _mon(tmp_path, settings, be)
    for _ in range(2):
        assert mon.step()["action"] == "teardown_failed"
        assert pstate.get_phase(mon.config)["phase"] == "teardown_failed"
    be.ap_down_ok = True
    assert mon.step()["action"] == "disabled_teardown" and be.ap_active is False
    assert pstate.get_phase(mon.config)["phase"] == "idle"
    asked = list(be.calls)
    assert mon.step()["action"] == "noop" and be.calls == asked


def test_loop_end_takes_the_ap_down(tmp_path):
    mon, be, _, _ = _up(tmp_path)
    stop = threading.Event()
    stop.set()
    mon.run(stop)
    assert be.ap_active is False


def test_loop_end_frees_an_adapter_the_ap_has_stepped_aside_from(tmp_path):
    reg = Reg()
    mon, be, clk, _ = _up(tmp_path, MockBackend(online=False, known=[HOME]), reg)
    clk.tick(M.RETRY_SAVED_SECONDS)
    assert mon.step()["action"] == "retry_saved" and reg.held == {"wlan0"}
    stop = threading.Event()
    stop.set()
    mon.run(stop)
    assert reg.held == set()


@pytest.mark.parametrize("on", [True, False])
def test_dns_snippet_left_by_a_power_cut_is_removed_at_the_start(tmp_path, on):
    """Any other hotspot would send its phones to an address that is not there."""
    conf = tmp_path / "captive.conf"
    conf.write_text("address=/#/10.42.0.1\n")
    be = MockBackend(online=True)
    ProvisioningMonitor(be, _cfg(tmp_path), captive_dns_path=str(conf), now_fn=Clock(),
                        settings_fn=lambda: _settings(provisioning_enabled=on)).step()
    assert not conf.exists() and be.names() == (["is_online"] if on else [])


def test_dns_snippet_is_there_before_dnsmasq_starts(tmp_path):
    conf = tmp_path / "captive.conf"

    class Dns(MockBackend):
        def ap_up(self, settings):                           # dnsmasq starts in here
            self.seen = conf.read_text() if conf.exists() else ""
            return super().ap_up(settings)

    be = Dns(online=False, ap_up_ok=False)
    mon = ProvisioningMonitor(be, _cfg(tmp_path), captive_dns_path=str(conf), now_fn=Clock(),
                              settings_fn=lambda: _settings(grace_seconds=0))
    assert mon.step()["action"] == "ap_raise_failed"
    assert "address=/#/10.42.0.1" in be.seen
    assert not conf.exists()                                 # a failed AP leaves none behind
