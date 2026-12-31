# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The management hotspot on 5 GHz: a setting that ships off, a channel without radar on which
the adapter and the country let it send, asked before every start, and the way back to 2.4 GHz
when it does not come up there. Invented adapters and a mock backend; nothing is ever started."""
from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from core import adapters
from core import mgmt_ap as cfgmod
from core import mgmt_ap_service as S
from core import provisioning_net as net
from core.provisioning_backend import MockBackend
from tests.core.iw_world import CHIP, CHIP_LISTENS, NANO, NO_COUNTRY, STICK_24, World
from tests.core.test_mgmt_ap_service import _settings, _sup

FIVE = {"mgmt_ap_ifname": "wlan2", "mgmt_ap_band": "5"}


@dataclass
class Radio(MockBackend):
    """Remembers on which channel each start was, 0 for 2.4 GHz."""
    starts: list = field(default_factory=list)
    five_ok: bool = True

    def ap_up(self, settings):
        self.starts.append(settings["ap_channel"])
        return super().ap_up(settings) if self.five_ok or not settings["ap_channel"] else False


@pytest.fixture
def pi(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.plug("wlan0", STICK_24, linked=True)
    world.plug("wlan2", CHIP)
    return world


def ready(tmp_path, backend=None, **over):
    """The supervisor with a clock in a list, the settings and the backend."""
    now, settings, be = [1000.0], _settings(**{**FIVE, **over}), backend or Radio()
    sup, _, _ = _sup(tmp_path, settings, backend=be, present=("wlan0", "wlan1", "wlan2"),
                     now_fn=lambda: now[0])
    return sup, be, settings, now


def said(sup):
    return cfgmod.get_status(sup.config)


# ── who may ─────────────────────────────────────────────────────────────────────
def test_the_channel_is_one_without_radar_that_both_the_adapter_and_the_country_allow(pi):
    pi.plug("wlan3", NANO)
    pi.plug("wlan4", CHIP_LISTENS)
    got = {i: adapters.hotspot_channel(i) for i in ("wlan0", "wlan2", "wlan3", "wlan4", "wlan9")}
    # wlan3 is the ear for 5 GHz: it could, but it never sends
    assert got == {"wlan0": 0, "wlan2": 36, "wlan3": 0, "wlan4": 36, "wlan9": 0}
    pi.country = "global\ncountry ZZ: DFS-UNSET\n\t(5170 - 5190 @ 20), (N/A, 20), (N/A), DFS\n" \
                 "\t(5190 - 5250 @ 40), (N/A, 20), (N/A)\n"
    assert adapters.hotspot_channel("wlan2") == 40
    pi.country = NO_COUNTRY                         # the setting of the country got lost
    assert adapters.hotspot_channel("wlan2") == 0


# ── the setting ─────────────────────────────────────────────────────────────────
def test_it_ships_on_2_4_ghz_and_takes_nothing_else_than_the_two_bands(tmp_path):
    from core.config import Config
    cfg = Config(root=tmp_path)
    assert cfgmod.load_mgmt_ap(cfg)["mgmt_ap_band"] == "2.4"
    for asked, kept in (("5", "5"), ("6", "2.4"), ("5", "5"), ("a; rm", "2.4"), (["5"], "2.4")):
        ok, _, _, seen = cfgmod.save_mgmt_ap(cfg, {"mgmt_ap_band": asked})
        assert ok and seen["mgmt_ap_band"] == kept == cfgmod.load_mgmt_ap(cfg)["mgmt_ap_band"]


def test_a_save_says_when_the_adapter_may_not():
    s = {**cfgmod.DEFAULTS, **_settings(), "mgmt_ap_band": "5"}
    info = {"wlan1": {"exists": True, "ap_capable": True, "five": False}}
    errors, warnings = cfgmod.validate_settings(s, iface_info=info)
    assert errors == [] and warnings == [
        "'wlan1' may not open a hotspot on 5 GHz here, so it will be on 2.4 GHz."]
    for other in ({**s, "mgmt_ap_band": "2.4"},):
        assert cfgmod.validate_settings(other, iface_info=info) == ([], [])
    info["wlan1"].pop("five")                       # not known: nothing is claimed
    assert cfgmod.validate_settings(s, iface_info=info) == ([], [])


def test_the_profile_for_5_ghz():
    s = cfgmod.profile_settings(_settings(), 40)
    m = net.build_ap_profile_args(s, con_name="sentinel-mgmt-ap")["modify"]
    val = dict(zip(m[3::2], m[4::2]))
    assert (val["802-11-wireless.band"], val["802-11-wireless.channel"]) == ("a", "40")
    assert val["wifi-sec.pmf"] == "disable"
    before = dict(s, ap_channel=0)
    m = net.build_ap_profile_args(before)["modify"]
    assert m == net.build_ap_profile_args(
        {k: v for k, v in before.items() if k != "ap_channel"})["modify"]
    assert "bg" in m and "802-11-wireless.channel" not in m


# ── the start ───────────────────────────────────────────────────────────────────
def test_it_comes_up_on_5_ghz_and_says_on_which_channel(tmp_path, pi):
    sup, be, _, _ = ready(tmp_path)
    assert sup.step()["action"] == "ap_raised" and be.starts == [36]
    assert (said(sup)["detail"], said(sup)["warning"]) == ("on wlan2, channel 36 (5 GHz)", "")
    assert sup.step()["action"] == "holding" and be.starts == [36]


def test_on_2_4_ghz_nobody_asks_for_a_channel(tmp_path, pi):
    for more in ({"mgmt_ap_band": "2.4"}, {"mgmt_ap_band": None}):
        pi.asked.clear()
        sup, be, _, _ = ready(tmp_path, **more)
        assert sup.step()["action"] == "ap_raised" and be.starts == [0]
        assert (said(sup)["detail"], said(sup)["warning"]) == ("on wlan2", "") and pi.asked == []


def test_where_5_ghz_is_not_allowed_it_is_on_2_4_and_says_so(tmp_path, pi):
    pi.country = NO_COUNTRY
    sup, be, _, _ = ready(tmp_path)
    assert sup.step()["action"] == "ap_raised" and be.starts == [0]
    assert said(sup)["warning"] == (
        "it is on 2.4 GHz and not on 5, because wlan2 may not open a hotspot there now")
    # asked again at the next start, not before: nobody is thrown off for it
    from tests.core.iw_world import EGYPT
    pi.country = EGYPT
    assert sup.step()["action"] == "holding" and be.starts == [0]
    be.ap_active = False
    assert sup.step()["action"] == "re_raised" and be.starts == [0, 36]
    assert said(sup)["warning"] == ""


def test_a_start_that_fails_on_5_ghz_goes_on_at_once_on_2_4(tmp_path, pi):
    sup, be, settings, now = ready(tmp_path, Radio(five_ok=False))
    assert sup.step()["action"] == "ap_raised" and be.starts == [36, 0]
    assert said(sup)["state"] == "up" and said(sup)["warning"] == (
        "it is on 2.4 GHz and not on 5, because wlan2 did not start it there")
    # the half of it that may have come up is taken down before the second start
    order = [n for n in be.names() if n in ("ap_up", "ap_down")]
    assert order == ["ap_down", "ap_up"]
    # it is not tried again with every start of the next hour ...
    be.ap_active = False
    now[0] += 120
    assert sup.step()["action"] == "re_raised" and be.starts == [36, 0, 0]
    assert "did not start it there" in said(sup)["warning"]
    be.ap_active, be.five_ok = False, True
    now[0] += S.WITHOUT_5
    assert sup.step()["action"] == "re_raised" and be.starts[3:] == [36]
    assert said(sup)["warning"] == ""


def test_a_new_setting_tries_5_ghz_again(tmp_path, pi):
    sup, be, settings, _ = ready(tmp_path, Radio(five_ok=False))
    sup.step()
    be.five_ok = True
    settings["mgmt_ap_ssid"] = "Other"
    assert sup.step()["action"] == "reconfigured" and be.starts == [36, 0, 36]


def test_when_neither_starts_5_ghz_was_not_the_reason(tmp_path, pi):
    sup, be, _, now = ready(tmp_path, Radio(ap_up_ok=False))
    assert sup.step()["action"] == "ap_raise_failed" and be.starts == [36, 0]
    assert said(sup)["state"] == "down" and said(sup)["detail"] == \
        "wlan2 did not start the hotspot"
    be.ap_up_ok = True
    now[0] += 61
    assert sup.step()["action"] == "ap_raised" and be.starts[2:] == [36]


def test_one_that_may_still_be_there_is_not_started_a_second_time(tmp_path, pi):
    sup, be, _, _ = ready(tmp_path, Radio(five_ok=False, ap_down_ok=False))
    assert sup.step()["action"] == "ap_raise_failed" and be.starts == [36]


def test_one_that_dies_at_once_on_5_ghz_comes_back_on_2_4(tmp_path, pi):
    sup, be, _, now = ready(tmp_path)
    sup.step()
    be.ap_active = False
    now[0] += S.SHORT_LIFE - 1
    assert sup.step()["action"] == "re_raised" and be.starts == [36, 0]
    assert "did not start it there" in said(sup)["warning"]


def test_one_that_was_up_for_long_comes_back_on_5_ghz(tmp_path, pi):
    sup, be, _, now = ready(tmp_path)
    sup.step()
    be.ap_active = False
    now[0] += S.SHORT_LIFE + 1
    assert sup.step()["action"] == "re_raised" and be.starts == [36, 36]


@pytest.mark.parametrize("before, after, starts", [("2.4", "5", [0, 36]), ("5", "2.4", [36, 0])])
def test_another_band_reaches_the_running_hotspot(tmp_path, pi, before, after, starts):
    sup, be, settings, _ = ready(tmp_path, mgmt_ap_band=before)
    sup.step()
    settings["mgmt_ap_band"] = after
    assert sup.step()["action"] == "reconfigured" and be.starts == starts
    assert sup.step()["action"] == "holding"
