# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ordinary search for networks on both bands: what iw says, who searches, and what an answer
does not mean. The radio is invented (tests/core/iw_world.py)."""
from __future__ import annotations

import pytest

from core import airsearch, bands, state
from core.airsearch import Found, parse, search
from core.config import Config
from core.radio import known
from tests.core.iw_world import CHIP, NANO, STICK_24, World

LOW, HIGH = "00:00:5E:00:53:01", "00:00:5E:00:53:05"       # the two radios of the own router
ROUTER = ("192.0.2.1", LOW)
NEXT = "02:00:00:00:52:01"


def bss(mac: str, channel: int, name: str = "Lab-WiFi", *, dbm: str = "-53.00 dBm", ago: int = 120,
        more: str = "", cap: str = "ESS Privacy ShortSlotTime (0x0411)", joined: bool = False,
        mhz: str = "") -> str:
    """One access point as iw 6.9 prints it."""
    return (f"BSS {mac.lower()}(on wlan2){' -- associated' if joined else ''}\n"
            "\tlast seen: 4711.812s [boottime]\n\tTSF: 1234567890 usec (0d, 00:20:34)\n"
            f"\tfreq: {mhz or f'{bands.mhz(channel)}.0'}\n\tbeacon interval: 100 TUs\n"
            f"\tcapability: {cap}\n\tsignal: {dbm}\n\tlast seen: {ago} ms ago\n"
            "\tInformation elements from Probe Response frame:\n"
            f"\tSSID: {name}\n\tSupported rates: 6.0* 9.0 12.0* 18.0 24.0* 36.0 48.0 54.0 \n{more}")


def rsn(suites: str = "PSK", ciphers: str = "CCMP", kind: str = "RSN") -> str:
    return (f"\t{kind}:\t * Version: 1\n\t\t * Group cipher: TKIP\n"
            f"\t\t * Pairwise ciphers: {ciphers}\n\t\t * Authentication suites: {suites}\n"
            "\t\t * Capabilities: 16-PTKSA-RC (0x000c)\n")


WIDE = ("\tHT operation:\n\t\t * primary channel: 36\n\t\t * secondary channel offset: above\n"
        "\tVHT operation:\n\t\t * channel width: 1 (80 MHz)\n\t\t * center freq segment 1: 42\n")
WPS = "\tWPS:\t * Version: 1.0\n\t\t * Wi-Fi Protected Setup State: 2 (Configured)\n"


# --------------------------------------------------------------------------- #
# what iw says
# --------------------------------------------------------------------------- #
def test_an_access_point_on_5_ghz():
    f, = parse(bss(HIGH, 36, joined=True, more=rsn("PSK SAE") + WIDE + WPS))
    assert f == Found(HIGH, "Lab-WiFi", 36, 5180, -53, "WPA3 WPA2", True, "CCMP", "PSK SAE", False,
                      80, .12)
    assert f.row() == {"bssid": HIGH, "essid": "Lab-WiFi", "channel": "36", "signal": "-53",
                       "encryption": "WPA3 WPA2", "cipher": "CCMP", "auth": "PSK SAE",
                       "beacons": None}


@pytest.mark.parametrize("more, cap, security, cipher, auth", [
    (rsn(), "ESS Privacy", "WPA2", "CCMP", "PSK"),
    (rsn("SAE"), "ESS Privacy", "WPA3 WPA2", "CCMP", "SAE"),           # as airodump-ng says it
    (rsn("OWE"), "ESS Privacy", "WPA3 WPA2", "CCMP", "OWE"),
    (rsn("IEEE 802.1X"), "ESS Privacy", "WPA2", "CCMP", "MGT"),
    (rsn(ciphers="CCMP TKIP") + rsn(kind="WPA", ciphers="TKIP"), "ESS Privacy", "WPA2 WPA",
     "CCMP TKIP", "PSK"),
    ("", "ESS Privacy", "WEP", "", ""), ("", "ESS", "OPEN", "", "")])
def test_the_encryption_has_the_words_of_airodump(more, cap, security, cipher, auth):
    f, = parse(bss(NEXT, 6, more=more, cap=cap))
    assert (f.security, f.cipher, f.auth) == (security, cipher, auth)


def test_a_box_that_says_its_number_says_it_on_each_of_its_bands():
    number = "8ddbbd1b-9ef3-5d6e-9a10-02000000500a"
    said = f"\t\t * UUID: {number.upper()}\n\t\t * Manufacturer: Example\n"
    low, high = parse(bss(NEXT, 6, more=WPS + said) + bss(HIGH, 36, more=rsn() + WPS + said))
    assert low.uuid == high.uuid == number and low.wps and "uuid" not in low.row()
    for none in ("", "\t\t * UUID: 00000000-0000-0000-0000-000000000000\n", "\t\t * UUID: (invalid, length=3)\n"):
        assert parse(bss(NEXT, 6, more=WPS + none))[0].uuid == ""
    assert parse(bss(NEXT, 6, more="\tVendor specific: UUID: " + number + "\n"))[0].uuid == "", "only in its own element"


def test_wps_is_there_or_locked_or_not_known():
    def of(text):
        return parse(text)[0]
    assert of(bss(NEXT, 6)).wps is False
    assert of(bss(NEXT, 6, more=WPS + "\t\t * AP setup locked: 0x01\n")).locked
    assert of("BSS 02:00:00:00:52:01(on wlan2)\n\tfreq: 2437\n").wps is None
    assert of("BSS 02:00:00:00:52:01(on wlan2)\n\tfreq: 2437\n").security == ""


def test_widths_and_6_ghz():
    assert parse(bss(NEXT, 36, more=WIDE.split("\tVHT")[0]))[0].width == 40
    f, = parse(bss(NEXT, 0, mhz="5955.0"))
    assert (f.channel, f.mhz, f.width) == (None, 5955, 20) and f.row()["channel"] == ""


@pytest.mark.parametrize("name, shown", [
    ("", ""), (r"\x00\x00\x00", ""), (r"Caf\xc3\xa9", "Café"), ("a, b", "a, b"),
    (r"x\x0a\x09RSN: * Version: 1", "xRSN: * Version: 1"), (r"<b>\x1b[31m", "<b>[31m"),
    ("BSS 02:00:00:00:00:99(on wlan2)", "BSS 02:00:00:00:00:99(on wlan2)")])
def test_a_network_name_is_only_a_name(name, shown):
    f, = parse(bss(NEXT, 6, name, cap="ESS"))
    assert f.ssid == shown and f.security == "OPEN"


@pytest.mark.parametrize("said", [
    "", "command failed", "BSS", "BSS 02:00:00:00:52:01(on wlan2)\n",
    "BSS 02:00:00:00:52:01(on wlan2)\n\tfreq: 99999\n",
    "BSS zz:00:00:00:52:01(on wlan2)\n\tfreq: 2437\n",
    "BSS 02:00:00:00:52:01(on wlan2)\n\tfreq: 60480\n\tsignal: 65/100\n"])
def test_what_makes_no_sense_is_nothing(said):
    assert parse(said) == []


# --------------------------------------------------------------------------- #
# who searches
# --------------------------------------------------------------------------- #
class Air:
    """The access points around, and what the adapters are told to do."""

    def __init__(self, pi: World, monkeypatch) -> None:
        self.pi, self.asked, self.points, self.answers = pi, [], [], []
        self.slept = 0.0
        monkeypatch.setattr(airsearch, "_root", self.root)

    def root(self, *args):
        self.asked.append(args)
        if self.answers:
            answer = self.answers.pop(0)
            if answer is not None:
                return answer
        if args[0] == "ip":
            return 0, ""
        assert args[:2] == ("iw", "dev") and args[3] == "scan"
        assert args[4] == "dump" or args[-1] == "passive", "it never asks aloud"
        there = [int(a) for a in args[5:-1]]
        return 0, "".join(bss(mac, c, name) for mac, c, name in self.points
                          if args[4] == "dump" or bands.mhz(c) in there)

    def sleep(self, seconds: float) -> None:
        self.slept += seconds


@pytest.fixture
def pi(tmp_path, monkeypatch) -> World:
    world = World(tmp_path, monkeypatch)
    world.plug("wlan0", STICK_24, linked=True)
    world.plug("wlan1", STICK_24)
    world.plug("wlan2", CHIP)
    monkeypatch.setattr(known, "_router", lambda: ROUTER)
    monkeypatch.setattr(known, "own_macs", lambda: [])
    return world


@pytest.fixture
def air(pi, monkeypatch) -> Air:
    out = Air(pi, monkeypatch)
    out.points = [(LOW, 6, "Lab-WiFi"), (HIGH, 100, "Lab-WiFi"), (NEXT, 13, "Next door")]
    return out


@pytest.fixture
def config(tmp_path) -> Config:
    return Config(root=tmp_path)


def test_the_chip_searches_both_bands_and_the_stick_what_it_lacks(air, config):
    got = search(config)
    assert {(f.bssid, f.channel) for f in got.rows} == {(LOW, 6), (HIGH, 100), (NEXT, 13)}
    assert got.iface == "wlan2, wlan1" and got.bands == ("2.4", "5") and got.why == ""
    assert set(got.channels) == {*range(1, 14), *range(36, 65, 4), *range(100, 145, 4),
                                 *range(149, 166, 4)}
    assert air.asked[-1] == ("iw", "dev", "wlan1", "scan", "freq", "2467", "2472", "passive")
    assert all(len(a) <= 6 + airsearch.AT_ONCE for a in air.asked)
    assert state.get_interface_registry(config).reservations() == {}


def test_only_the_channels_that_are_wanted(air, config):
    got = search(config, [100])
    assert [f.bssid for f in got.rows] == [HIGH] and got.channels == (100,) and not got.why
    assert air.asked == [("iw", "dev", "wlan2", "scan", "freq", "5500", "passive")]
    got = search(config, [100, 173])
    assert got.channels == (100,)
    assert got.why == "No Wi-Fi adapter here can look for networks on channel 173 (5 GHz)."


def test_a_silent_band_is_not_a_band_that_was_not_searched(air, pi, config):
    air.points = []
    got = search(config)
    assert got.rows == () and got.bands == ("2.4", "5") and got.why == ""
    pi.unplug("wlan2")
    got = search(config)
    assert got.bands == ("2.4",)
    assert got.why == "No free Wi-Fi adapter here can look for networks on 5 GHz."
    pi.unplug("wlan1")
    got = search(config)
    assert (got.rows, got.bands, got.iface) == ((), (), "")
    assert got.why == "The USB Wi-Fi adapter carries the Pi's own connection."


def test_the_ear_for_5_ghz_is_left_alone(air, pi, config):
    pi.unplug("wlan2")
    pi.plug("wlan3", NANO)
    search(config)
    assert {a[2] for a in air.asked} == {"wlan1"}


def test_an_adapter_that_somebody_has(air, config):
    held = state.get_interface_registry(config)
    held.claim("wlan1", f"{state.LOAN}find", label="Find it")
    assert search(config).why == "", "the chip was on both bands"
    held.claim("wlan2", "mgmt-ap", mode="ap", label="Management hotspot")
    got = search(config)
    assert got.bands == () and got.why == "The USB Wi-Fi adapter is in use: Find it."
    assert search(config, [36]).why == "The built-in Wi-Fi chip is in use: Management hotspot."
    held.release("wlan1")
    got = search(config)
    assert got.bands == ("2.4",)
    assert got.why == "The built-in Wi-Fi chip is in use: Management hotspot."


def test_while_somebody_else_searches_it_waits_then_takes_what_was_heard(air, config):
    busy = (240, "command failed: Device or resource busy (-16)")
    air.answers = [busy]
    assert search(config, [100], sleep=air.sleep).rows and air.slept == 1
    air.answers, air.asked = [busy] * airsearch.TRIES, []
    got = search(config, [100], sleep=air.sleep)
    assert air.asked[-1][-2:] == ("scan", "dump")
    assert [f.bssid for f in got.rows] == [HIGH], "only what was asked for"
    assert got.channels == (100,) and got.why == ""
    air.answers = [(0, bss(HIGH, 100, ago=31_000) + bss(NEXT, 100, ago=2_000))]
    assert [f.bssid for f in search(config, [100]).rows] == [NEXT], "that one is old"


def test_the_search_of_somebody_else_proves_no_silence(air, config):
    """Nobody tells where the other one has searched."""
    busy = (240, "command failed: Device or resource busy (-16)")
    air.answers = [busy] * airsearch.TRIES
    got = search(config, [36, 100], sleep=air.sleep)
    assert got.channels == (100,), "on 36 nothing was heard, and nobody knows why"
    assert got.why == "The built-in Wi-Fi chip could not search (another search is running)."
    air.points, air.answers = [], [busy] * airsearch.TRIES
    got = search(config, [36, 100], sleep=air.sleep)
    assert (got.rows, got.channels, got.bands) == ((), (), ()) and got.why


def test_an_adapter_that_is_asleep_is_woken_and_put_back(air, config):
    air.answers = [(156, "command failed: Network is down (-100)")]
    assert search(config, [100]).rows
    assert [a[3:] for a in air.asked if a[0] == "ip"] == [("wlan2", "up"), ("wlan2", "down")]


@pytest.mark.parametrize("said, why", [
    ("sudo: a password is required",
     "The built-in Wi-Fi chip could not search (sudo: a password is required)."),
    ("command failed: No such device (-19)",
     "The built-in Wi-Fi chip could not search (command failed: No such device (-19)).")])
def test_a_search_that_fails_says_why(air, config, said, why):
    air.answers = [(1, said)] * 9
    got = search(config, [36, 40])
    assert (got.rows, got.bands, got.why) == ((), (), why)
    assert state.get_interface_registry(config).reservations() == {}


def test_it_can_be_stopped(air, config):
    got = search(config, stopping=lambda: len(air.asked) >= 1)
    assert got.why == airsearch.STOPPED and len(got.channels) == airsearch.AT_ONCE
    assert len(air.asked) == 1 and state.get_interface_registry(config).reservations() == {}


def test_a_scan_that_asks_for_the_adapter_gets_it(air, config, monkeypatch):
    """A scan waits only some seconds for an adapter that is lent."""
    held, root = state.get_interface_registry(config), air.root

    def busy(*args):
        assert not held.claim("wlan2", "run-1", label="Wi-Fi scan")[0]
        return root(*args)
    monkeypatch.setattr(airsearch, "_root", busy)
    got = search(config, bands.on("5"))
    assert len(air.asked) == 1 and len(got.channels) == airsearch.AT_ONCE
    assert got.why == "The built-in Wi-Fi chip could not search (a scan needs it)."
    assert held.claim("wlan2", "run-1", label="Wi-Fi scan")[0], "it is free again"


def test_a_scan_has_the_chip_back_that_the_radar_measures_with(air, pi, config):
    """The radar gives it back when a scan runs, but that takes some seconds, and while the usual
    firmware is loaded the adapter is not there at all."""
    held, slept = state.get_interface_registry(config), []
    assert held.claim("wlan2", "radio-measure", label="Movement radar")[0]
    assert "in use: Movement radar" in search(config, [100]).why, "who is no scan does not wait"
    assert not held.reservations()["wlan2"].get("wanted")

    def sleep(seconds):
        slept.append(seconds)
        assert held.reservations()["wlan2"]["wanted"]
        if len(slept) == 2:
            pi.unplug("wlan2")
        if len(slept) == 4:
            pi.plug("wlan2", CHIP)
            held.release("wlan2", "radio-measure")
    got = search(config, [100], sleep=sleep, first=True)
    assert got.channels == (100,) and got.why == "" and len(slept) == 4


def test_a_scan_does_not_wait_for_ever_and_leaves_the_ear_alone(air, pi, config):
    held, slept = state.get_interface_registry(config), []
    pi.plug("wlan5", NANO)
    held.claim("wlan5", "radio-ear5", label="Ear for 5 GHz")
    assert search(config, [100], sleep=slept.append, first=True).channels == (100,) and not slept
    held.claim("wlan2", "radio-measure", label="Movement radar")
    got = search(config, [100], sleep=slept.append, first=True)
    assert sum(slept) == state.LOAN_WAIT and "Movement radar" in got.why
    assert not held.reservations()["wlan5"].get("wanted")


def test_two_searches_never_share_an_adapter(air, config, monkeypatch):
    """Else the first to end would give it away under the second."""
    second, root = [], air.root

    def again(*args):
        if not second:
            second.append(None)
            second[0] = search(config, [100])
            assert state.get_interface_registry(config).holder_label("wlan2") == airsearch.LABEL
        return root(*args)
    monkeypatch.setattr(airsearch, "_root", again)
    assert search(config, [100]).rows
    assert second[0].why == "The built-in Wi-Fi chip is in use: Search for networks."
    assert second[0].rows == () and second[0].bands == ()


def test_what_it_finds_of_the_own_router_is_remembered(air, config):
    """The box has never been connected on 5 GHz, and no ear is there."""
    air.points.append(("02:00:00:00:66:01", 44, "Lab-WiFi"))       # only our name: not ours
    assert known.home(config, links_=[], own=[]).channels("5") == ()
    search(config)
    home = known.home(config, links_=[], own=[])
    assert home.channels("5") == (100,) and home.main(band="5").bssid == HIGH
    air.points = [(HIGH, 36, "Lab-WiFi")]                          # it has left the radar channel
    search(config, bands.on("5"))
    assert known.home(config, links_=[], own=[]).channels("5") == (36,)
