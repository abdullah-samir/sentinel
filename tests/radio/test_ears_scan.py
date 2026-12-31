# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check in a scan: what Kismet's recording says about the adapter, the step
``blue.ear_check`` with and without the engine, and the block in the report."""
import json
import logging
import sqlite3
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from types import SimpleNamespace

import pytest

from core import findings, kismetdb, listening, orchestrator
from core.adapters import NO_EAR, ONLY_SEARCHED
from core.baseline import compute_changes
from core.config import Config
from core.kismetdb import parse_kismetdb
from core.radio import client, hearing, history, known, record
from core.radio.link import Reading
from core.radio.part_ears import EarsPart
from core.schema import RunResult
from core.state import LOAN, get_interface_registry
from core.store import Store
from plugins.blue import ear_check, kismet_monitor
from plugins.blue.ear_check import EarCheck
from plugins.blue.kismet_monitor import KismetMonitor
from reporting import report_engine
from reporting.radio import sections
from tests.core.iw_world import CHIP, STICK_24, World
from tests.radio import ears_kismet as rec
from tests.radio import simboard as sim
from tests.radio.five_frames import ROUTER_5, beacon, radio
from tests.radio.helpers import Lab, home
from tests.radio.test_ears_live import _sweep

OWN = {sim.ROUTER: 6}


# --------------------------------------------------------------------------- #
# counting in Kismet's recording
# --------------------------------------------------------------------------- #
def _counted(path, own=OWN):
    return parse_kismetdb(path, own=own).beacons.get(sim.ROUTER)


@pytest.mark.parametrize("loss", [0, .5, .8, 1])
def test_the_estimate_is_near_the_truth(tmp_path, loss):
    truth, said = [], []
    for seed in range(10):
        path = tmp_path / f"{seed}.kismet"
        truth.append(rec.recording(path, loss, seed=seed)["share"])
        got = _counted(path)
        said.append(got["heard"] / got["wanted"])
        assert 55 <= got["wanted"] <= 85 and got["channel"] == 6 and 5 <= got["seconds"] <= 9
    assert mean(said) == pytest.approx(mean(truth), abs=.05)
    assert max(abs(a - b) for a, b in zip(said, truth)) <= .15


def test_a_deaf_adapter_hears_nothing_which_is_not_the_same_as_not_measured(tmp_path):
    rec.recording(tmp_path / "a", 1)
    got = _counted(tmp_path / "a")
    assert 55 <= got.pop("wanted") <= 85
    assert got == {"channel": 6, "heard": 0, "seconds": 7, "signal": None, "about": True}


def _still(share=1.0, seconds=60, khz=2437000.0, beacons=True):
    """An adapter that stays where it is. Other people's data goes on all the time."""
    rows = [(rec.START + i * rec.INTERVAL, sim.ROUTER, khz, -60, rec.frame(0x80, sim.ROUTER))
            for i in range(round(seconds / rec.INTERVAL)) if beacons and i % 10 < 10 * share]
    return rows + [(rec.START + i / 20, sim.NEIGHBOUR, khz, -70, rec.frame(0x08, sim.NEIGHBOUR))
                   for i in range(seconds * 20)]


def test_an_adapter_that_does_not_hop(tmp_path):
    rec.write(tmp_path / "here", _still(.8), hopping=False)
    got = _counted(tmp_path / "here")
    assert got["heard"] / got["wanted"] == pytest.approx(.8, abs=.02) and not got["about"]
    assert got["seconds"] == 60 and got["signal"] == -60
    rec.write(tmp_path / "elsewhere", _still(khz=2462000.0), hopping=False)
    assert _counted(tmp_path / "elsewhere") is None


@pytest.mark.parametrize("loss", [0, .5, 1])
def test_a_second_adapter_on_five_gigahertz_is_counted_by_its_own_list(tmp_path, loss):
    truth, said = [], []
    for seed in range(6):
        truth.append(rec.five(tmp_path / f"{seed}", loss, seed=seed)["share"])
        beacons = parse_kismetdb(tmp_path / f"{seed}", own={**OWN, ROUTER_5: None if loss == .5
                                                            else 36}).beacons
        got, low = beacons[ROUTER_5], beacons[sim.ROUTER]
        said.append(got["heard"] / got["wanted"])
        # One of 25 places in its list, not one of 38: 180 s, 7 of them here.
        assert 50 <= got["wanted"] <= 90 and got["channel"] == 36 and 5 <= got["seconds"] <= 9
        assert low["channel"] == 6 and 110 <= low["wanted"] <= 160
    assert mean(said) == pytest.approx(mean(truth), abs=.08)


def test_one_adapter_stands_still_beside_one_that_hops(tmp_path):
    hopping = [str(c) for c in range(1, 14)]
    five = [(t, ROUTER_5 if mac == sim.ROUTER else mac, 5180000.0, dbm, packet)
            for t, mac, _khz, dbm, packet in _still(.8) if mac != sim.ROUTER] + [
        (rec.START + i * rec.INTERVAL, ROUTER_5, 5180000.0, -60,
         radio(36, rate=12) + beacon(number=i)) for i in range(580) if i % 10 < 8]
    rec.write(tmp_path / "a", five, hopping, more=[([], False)])
    got = parse_kismetdb(tmp_path / "a", own={ROUTER_5: 36}).beacons[ROUTER_5]
    assert got["heard"] / got["wanted"] == pytest.approx(.8, abs=.02) and not got["about"]
    assert got["seconds"] == 60


def test_time_without_beacons_of_anybody_is_the_adapters_fault(tmp_path):
    early = [r for r in _still(seconds=90) if r[1] != sim.ROUTER or r[0] < rec.START + 30]
    rec.write(tmp_path / "early", early)
    got = _counted(tmp_path / "early")
    assert got["heard"] == got["wanted"] and got["wanted"] < 300
    rec.write(tmp_path / "never", _still(beacons=False), ["6"])
    assert _counted(tmp_path / "never") is None


def test_two_senders_under_one_address_are_not_perfect_hearing(tmp_path):
    rows = _still()
    twice = [(t + .03, *more) for t, *more in rows if more[0] == sim.ROUTER]
    rec.write(tmp_path / "a", rows + twice)
    assert _counted(tmp_path / "a") is None


def test_damaged_frames_prove_nothing_but_are_judged_as_before(tmp_path):
    rec.write(tmp_path / "a", _still(), damaged=2)
    rec.write(tmp_path / "b", _still())
    a, b = parse_kismetdb(tmp_path / "a", own=OWN), parse_kismetdb(tmp_path / "b", own=OWN)
    assert a.beacons[sim.ROUTER]["heard"] < b.beacons[sim.ROUTER]["heard"]
    assert a.deauth == b.deauth


def test_without_the_channel_of_the_frames_nothing_is_counted(tmp_path):
    rec.recording(tmp_path / "a", .2)
    with sqlite3.connect(tmp_path / "a") as db:
        db.execute("ALTER TABLE packets DROP COLUMN frequency")
    got = parse_kismetdb(tmp_path / "a", own=OWN)
    assert got.beacons == {} and got.recorded


def test_a_file_that_is_cut_off_damaged_or_empty_raises_nothing(tmp_path):
    rec.recording(tmp_path / "whole", .2)
    raw = (tmp_path / "whole").read_bytes()
    for name, content in (("cut", raw[:len(raw) // 2]), ("junk", b"not a database" * 99),
                          ("empty", b""), ("torn", raw[:9000] + b"\xff" * 5000 + raw[14000:])):
        (tmp_path / name).write_bytes(content)
        got = parse_kismetdb(tmp_path / name, own=OWN).beacons.get(sim.ROUTER)
        assert got is None or got["heard"] <= got["wanted"]
    assert parse_kismetdb(tmp_path / "missing", own=OWN).beacons == {}


def test_no_own_access_point_known_means_not_counted(tmp_path):
    rec.recording(tmp_path / "a", 0)
    got = parse_kismetdb(tmp_path / "a")
    assert got.beacons == {} and got.counting == ""
    assert got.recorded == pytest.approx((rec.START, rec.START + 90), abs=1.5)
    assert _counted(tmp_path / "a", {sim.ROUTER: None})["channel"] == 6     # its beacon says so


def test_the_verdicts_about_disconnects_do_not_change(tmp_path, monkeypatch):
    rec.recording(tmp_path / "a", .3, kicks=300)
    with_, without = (parse_kismetdb(tmp_path / "a", own=own) for own in (OWN, None))
    monkeypatch.setattr(kismetdb, "_HEAD", 100_000)
    assert with_.deauth == without.deauth == parse_kismetdb(tmp_path / "a").deauth
    assert with_.deauth[sim.ROUTER].frames == 300


def test_an_access_point_is_on_the_channel_that_its_beacons_name(tmp_path):
    rec.write(tmp_path / "a", [])
    beacon = "dot11.device.last_beaconed_ssid_record"
    with sqlite3.connect(tmp_path / "a") as db:
        for mac, named in (("01", "6"), ("02", ""), ("03", "0"), ("04", "6HT40")):
            db.execute("INSERT INTO devices VALUES (1, 2, '', 'IEEE802.11', ?, 'Wi-Fi AP', ?)", (
                f"02:00:00:00:00:{mac}", json.dumps({
                    "kismet.device.base.channel": "8", "dot11.device": {beacon: {
                        "dot11.advertisedssid.channel": named}}})))
    assert [a["channel"] for a in parse_kismetdb(tmp_path / "a").wifi_aps] == ["6", "8", "8", "8"]


# --------------------------------------------------------------------------- #
# what blue.kismet_monitor hands on
# --------------------------------------------------------------------------- #
def _context(root, lab=None, started=rec.START, **config):
    run = RunResult(run_id="2027-01-15_08-00_wireless-survey_000001", workflow="wireless_survey",
                    started_at=datetime.fromtimestamp(started, timezone.utc).isoformat(),
                    target="192.0.2.0/24")
    store = Store(run, Path(root) / "run.json")
    return SimpleNamespace(config=lab.config if lab else Config(root=root, **config),
                           store=store, log=logging.getLogger("test.ears"), kb=None,
                           workflow="wireless_survey", target="")


@pytest.fixture
def at_home(monkeypatch):
    """The own network is known, and the Pi is connected to its router."""
    place = SimpleNamespace(home=home(), reading=Reading(
        True, sim.ROUTER, signal=-64, inactive_ms=20))
    monkeypatch.setattr(known, "home", lambda config, *a, **k: place.home)
    monkeypatch.setattr(ear_check.link, "read", lambda link: place.reading)
    monkeypatch.setattr(ear_check, "_now", lambda: rec.START + 600)
    return place


def test_kismet_hands_on_what_it_counted(tmp_path, at_home):
    rec.recording(tmp_path / "a", .2)
    ctx = _context(tmp_path, kismet_db=str(tmp_path / "a"))
    KismetMonitor().run(ctx)
    row = ctx.store.get("wifi.beacons")[sim.ROUTER]
    assert set(row) == {"channel", "heard", "wanted", "seconds", "signal", "about"}
    recorded = ctx.store.get("wifi.recorded")
    assert recorded["to"] - recorded["from"] == pytest.approx(90, abs=2)


def test_kismet_works_as_before_when_the_own_network_is_not_known(tmp_path, monkeypatch):
    def broken(config):
        raise OSError("no such file")
    monkeypatch.setattr(known, "home", broken)
    rec.recording(tmp_path / "a", .2, kicks=50)
    with sqlite3.connect(tmp_path / "a") as db:
        db.execute("INSERT INTO alerts VALUES (1, 0, '', ?, 'DEAUTHFLOOD', '{}')", [sim.ROUTER])
    ctx = _context(tmp_path, kismet_db=str(tmp_path / "a"))
    KismetMonitor().run(ctx)
    assert ctx.store.get("wifi.beacons") == {}
    assert [f.type for f in ctx.store.findings()] == ["wireless_alert"]


def _emit(ctx, **client_):
    KismetMonitor()._emit(ctx, kismetdb.KismetResult(clients=[
        {"mac": sim.LAMP, "type": "Wi-Fi Client", "bssid": sim.ROUTER, **client_}]))


def test_the_strength_that_another_ear_heard_is_kept(tmp_path):
    ctx = _context(tmp_path)
    ctx.store.add_asset("192.0.2.30", mac=sim.LAMP, alive=True, extra={
        "wifi": {"role": "client", "signal": "-60", "seen_by": "airodump-ng"}})
    _emit(ctx, signal="-70", first_seen=100, last_seen=160)
    (lamp,) = ctx.store.assets()
    assert lamp.extra["wifi"]["heard"] == {"airodump-ng": -60, "kismet": -70}
    assert (lamp.extra["wifi"]["first"], lamp.extra["wifi"]["last"]) == (100, 160)
    _emit(ctx, signal="-66")
    assert lamp.extra["wifi"]["heard"] == {"airodump-ng": -60, "kismet": -66}


@pytest.mark.parametrize("before", ["-1", "", None, "strong"])
def test_only_spoken_to_is_no_strength(tmp_path, before):
    ctx = _context(tmp_path)
    ctx.store.add_asset("192.0.2.30", mac=sim.LAMP, alive=True, extra={
        "wifi": {"role": "client", "signal": before, "seen_by": "airodump-ng"}})
    _emit(ctx, signal="-70")
    assert "heard" not in ctx.store.assets()[0].extra["wifi"]


def test_a_wifi_client_has_its_first_and_last_time(tmp_path):
    ctx = _context(tmp_path)
    _emit(ctx, first_seen=100, last_seen=160)
    assert ctx.store.assets()[0].extra["wifi"] == {"first": 100, "last": 160}


def _free(config):
    """The adapter that Kismet would take on 2.4 GHz now, and why there is none."""
    ifaces, why = listening.order(config, [1, 6], listening.KISMET)
    return ifaces[0] if ifaces else why


def test_which_adapter_kismet_may_take(tmp_path, monkeypatch):
    config, pi = Config(root=tmp_path), World(tmp_path, monkeypatch)
    pi.plug("wlan0", STICK_24)                         # the names were dealt anew
    pi.plug("wlan1", STICK_24, linked=True)
    pi.plug("wlan2", CHIP)
    assert _free(config) == "wlan0"
    mac = pi.plug("wlan3", STICK_24)
    pi.linked = []                                     # the connection is lost
    assert "must stay free" in _free(config)
    monkeypatch.setattr(known, "uplink_mac", lambda config: mac)
    assert _free(config) == "wlan0"
    for iface in ("wlan0", "wlan1"):
        pi.unplug(iface)
    assert "own connection" in _free(config)


def test_kismet_takes_the_adapter_that_is_free(tmp_path, monkeypatch):
    config, pi = Config(root=tmp_path), World(tmp_path, monkeypatch)
    pi.plug("wlan0", STICK_24)
    pi.plug("wlan1", STICK_24)
    pi.plug("wlan2", CHIP, linked=True)
    registry = get_interface_registry(config)
    assert registry.claim("wlan0", "mgmt", mode="ap", label="hotspot")[0]
    assert _free(config) == "wlan1"
    assert registry.claim("wlan1", "other", label="a scan")[0]
    assert _free(config) == "The USB Wi-Fi adapter is in use: hotspot."
    # borrowed by a radio feature: it is given back at once
    registry.release("wlan0", "mgmt")
    assert registry.claim("wlan0", f"{LOAN}find")[0]
    pi.listens("wlan0")
    assert _free(config) == "wlan0"


# --------------------------------------------------------------------------- #
# the step blue.ear_check
# --------------------------------------------------------------------------- #
def _rf(seconds=600, **more):
    return {"heard_seconds": seconds, "window_seconds": seconds, "wifi_channels_heard": [6],
            "wifi_frames_seen": 80 * seconds, "transport": "bridge", **more}


def _kismet(ctx, heard=55, wanted=68, begin=None):
    ctx.store.set("wifi.beacons", {sim.ROUTER: {
        "channel": 6, "heard": heard, "wanted": wanted, "seconds": 7, "signal": -61,
        "about": True}})
    ctx.store.set("wifi.recorded", {"from": begin or rec.START + 20, "to": rec.START + 110})


def _engine(monkeypatch, lab):
    """The step asks the engine of the Lab, on the Lab's clock."""
    live = client.live
    monkeypatch.setattr(client, "live", lambda config, now=None: live(config, lab.time))
    monkeypatch.setattr(client, "ask", lambda config, key, verb, args=None, **_more:
                        lab.ask(key, verb, **(args or {})))
    monkeypatch.setattr(ear_check, "_now", lambda: lab.time)


def _scan(monkeypatch, root, share, seconds=600, **answer):
    """A run of ``seconds`` in which the engine counted this share for the big antenna, and
    said so (``told`` None: it named no share)."""
    monkeypatch.setattr(ear_check, "_now", lambda: rec.START + seconds)
    wanted = round(seconds / rec.INTERVAL)
    row = {"bssid": sim.ROUTER, "channel": 6, "heard": round(share * wanted), "wanted": wanted,
           "seconds": seconds, "signal": -53, "worst": None, **answer,
           "share": answer.get("told", share)}
    monkeypatch.setattr(client, "ask", lambda *a, **k: client.Answer(True, "", {"rows": [row]}))
    ctx = _context(root)
    ctx.store.annotate("rf", _rf(seconds))
    return ctx


def _run(ctx) -> dict:
    EarCheck().run(ctx)
    return record.of({"stats": ctx.store.run.stats}).get("ears", {})


def _ears(said) -> dict:
    return {e["key"]: e for e in said["ears"]}


def test_with_the_engine_and_the_addition(tmp_path, monkeypatch, at_home):
    lab = Lab(tmp_path, EarsPart, addition=True)
    lab.run(300)
    _engine(monkeypatch, lab)
    ctx = _context(tmp_path, lab, started=lab.time)
    lab.run(300)
    ctx.store.annotate("rf", _rf(300))
    ctx.store.add_asset(ip="esp:/dev/ttyX", kind="esp_sensor")
    ctx.store.set("rf.sweeps", [_sweep()])
    _kismet(ctx)
    ctx.store.set("wifi.recorded", {"from": lab.time - 200, "to": lab.time - 110})
    said = _run(ctx)
    ears = _ears(said)
    assert list(ears) == ["board", "adapter", "link", "radios"]
    assert ears["board"]["share"] > .95 and 280 <= ears["board"]["seconds"] <= 300
    assert said["headline"].startswith("Hears well: ") and said["level"] == "good"
    assert said["why"] == "" and hearing.said(said)[0] is True
    assert ears["adapter"]["about"] and ears["adapter"]["share"] == .809
    assert ears["link"]["signal"] == -64 and ears["link"]["share"] is None
    assert said["sweep"]["kind"] == "ok" and ears["radios"]["words"].startswith("Both answered")
    assert ctx.store.get("radio.hearing") == said and ctx.store.findings() == []
    assert ctx.store.assets()[0].extra["hearing"].endswith(" of 100 calls of your router")
    assert sim.ROUTER not in json.dumps(said) and sim.OWN_NAME not in json.dumps(said)


def test_a_router_that_was_off_for_half_of_the_scan_is_no_bad_hearing(
        tmp_path, monkeypatch, at_home):
    lab = Lab(tmp_path, EarsPart, addition=True)
    lab.run(60)
    _engine(monkeypatch, lab)
    ctx = _context(tmp_path, lab, started=lab.time)
    lab.run(600, step=1)
    lab.air.scene("router_off")
    lab.reading = at_home.reading = Reading(False)
    lab.run(600, step=1)
    ctx.store.annotate("rf", _rf(1200))
    board = _ears(_run(ctx))["board"]
    assert board["share"] > .95 and board["seconds"] <= 630
    assert ctx.store.findings() == []


def test_with_todays_firmware(tmp_path, monkeypatch, at_home):
    lab = Lab(tmp_path, EarsPart)
    lab.run(60)
    _engine(monkeypatch, lab)
    ctx = _context(tmp_path, lab, started=lab.time - 60)
    ctx.store.annotate("rf", _rf(60))
    _kismet(ctx)
    said = _run(ctx)
    board = _ears(said)["board"]
    assert (board["channel"], board["seconds"], board["share"]) == (6, 60, None)
    assert said["why"] == "How much the big antenna missed is not known: it needs the radio " \
                          "addition on the board."
    assert (said["headline"], said["level"]) == ("USB adapter: about 8 of 10", "none")
    assert hearing.said(said)[0] is None


def test_without_an_engine(tmp_path, monkeypatch, at_home):
    monkeypatch.setattr(ear_check, "_now", lambda: rec.START + 600)
    ctx = _context(tmp_path)
    ctx.store.annotate("rf", _rf())
    said = _run(ctx)
    assert set(_ears(said)) == {"board", "link"} and said["headline"] == "Not counted in this scan"
    assert said["why"] == "How much the big antenna missed is not known. " \
                          f"{client.NOT_RUNNING}"
    ctx = _context(tmp_path, radio_enabled=False)
    ctx.store.annotate("rf", _rf())
    assert "switched off" in _run(ctx)["why"]


def test_an_addition_that_did_not_count_says_why(tmp_path, monkeypatch, at_home):
    lab = Lab(tmp_path, EarsPart, addition=True)
    lab.home = at_home.home = home(channel=11)
    lab.run(60)
    _engine(monkeypatch, lab)
    ctx = _context(tmp_path, lab, started=lab.time - 60)
    ctx.store.annotate("rf", _rf(60))
    why = _run(ctx)["why"]
    assert "Your router is on channel 11. The big antenna hears only channel 6." in why


def test_kismet_alone(tmp_path, monkeypatch, at_home):
    monkeypatch.setattr(ear_check, "_now", lambda: rec.START + 120)
    ctx = _context(tmp_path)
    _kismet(ctx)
    said = _run(ctx)
    assert set(_ears(said)) == {"adapter", "link"}
    assert said["why"] == "The big antenna was not part of this scan."
    assert hearing.said(said) is None                      # no step has read the alarms


def test_nothing_to_measure_is_a_step_that_was_skipped(tmp_path, monkeypatch, at_home):
    at_home.reading = Reading(False)
    ctx = _context(tmp_path)
    assert _run(ctx) == {}
    (f,) = ctx.store.findings()
    assert (f.type, f.severity) == ("skipped", "info") and f.detail.startswith("skipped: no radio")


def test_a_recording_of_another_day_says_nothing_about_this_scan(tmp_path, at_home):
    ctx = _context(tmp_path)
    _kismet(ctx, begin=rec.START - 86400)
    assert "adapter" not in _ears(_run(ctx))


def test_an_adapter_that_heard_nothing_is_deaf_only_when_the_router_is_on(tmp_path, at_home):
    ctx = _context(tmp_path)
    _kismet(ctx, heard=0)
    assert _ears(_run(ctx))["adapter"]["share"] == 0
    at_home.reading = Reading(True, sim.NEIGHBOUR, signal=-60)
    ctx = _context(tmp_path)
    _kismet(ctx, heard=0)
    assert "adapter" not in _ears(_run(ctx))


def test_no_ear_speaks_for_another(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .2, seconds=300)
    _kismet(ctx, heard=65)
    may, sentence = hearing.said(_run(ctx))
    assert may is False and "could not hear well enough" in sentence


def test_bad_hearing_is_the_one_finding(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .41)
    ctx.store.annotate("network", {"gateway": "192.0.2.1"})
    said = _run(ctx)
    (f,) = ctx.store.findings()
    assert (f.type, f.severity, f.target) == ("radio_hearing", "low", "Big antenna")
    assert f.title == "The big antenna heard only 41 of 100 calls of your router"
    assert "2,402 of 5,859 did, on channel 6 in 10 minutes" in f.detail
    assert f.evidence == "ear=board channel=6 heard=2402 wanted=5859 seconds=600 signal=-53"
    assert {"ears", "coverage", "ear:board", "asset:192.0.2.1"} <= set(f.tags)
    assert said["level"] == "warn"
    assert findings.finding_class(vars(f)) == "notice"


@pytest.mark.parametrize("share, more", [(.97, {}), (.5, {}), (.2, {"seconds": 280})])
def test_no_finding_when_nobody_has_to_do_anything(tmp_path, monkeypatch, at_home, share, more):
    ctx = _scan(monkeypatch, tmp_path, share, **more)
    _run(ctx)
    assert ctx.store.findings() == []


def test_no_finding_while_the_box_was_carried_or_something_disturbs(
        tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .2)
    monkeypatch.setattr(client, "live", lambda config: client.Live(
        True, "", parts={"jam": {"verdict": "strong"}}))
    _run(ctx)
    assert ctx.store.findings() == []
    monkeypatch.setattr(client, "live", lambda config: client.Live(True, "", slot={
        "carried": True}))
    _run(ctx)
    assert ctx.store.findings() == []
    monkeypatch.setattr(client, "live", lambda config: client.Live(True, ""))
    history._diary(ctx.config).add({"at": rec.START, "heard_s": 600, "carried": True})
    _run(ctx)
    assert ctx.store.findings() == []


def test_two_senders_or_too_short_a_time_give_no_number(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .5, heard=11000, told=None)
    said = _run(ctx)
    assert "two senders may use its address" in said["why"]
    assert _ears(said)["board"]["share"] is None
    ctx = _scan(monkeypatch, tmp_path, .5, heard=40, wanted=80, seconds=8, told=None)
    assert _run(ctx)["why"] == "Too short to say."


def test_a_hole_takes_the_green_away(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .89, seconds=10800, worst={
        "from": rec.START + 600, "to": rec.START + 1800, "share": 0.0})
    said = _run(ctx)
    assert (said["level"], hearing.said(said)[0]) == ("note", None)
    ctx = _scan(monkeypatch, tmp_path, .97)
    ctx.store.run.started_at = datetime.fromtimestamp(rec.START - 9000, timezone.utc).isoformat()
    assert _run(ctx)["level"] == "note"                    # it listened for a small part only


def test_the_scan_before_is_named(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .96)
    _run(ctx)
    ctx.config.results_dir.mkdir(parents=True)
    ctx.store.run.finished_at = "2027-01-15T09:00:00+00:00"
    (ctx.config.results_dir / "a.json").write_text(json.dumps(ctx.store.to_dict()))
    assert _run(_scan(monkeypatch, tmp_path, .97))["before"]["of100"] == 96


def test_energy_everywhere_is_not_believed_while_the_wifi_ear_hears_well(
        tmp_path, monkeypatch, at_home):
    said = {}
    for share in (.97, .02):
        ctx = _scan(monkeypatch, tmp_path, share)
        ctx.store.set("rf.sweeps", [_sweep("ghost_energy")])
        said[share] = _run(ctx)["sweep"]
    assert (said[.97]["believe"], said[.97]["kind"]) == (False, "everywhere")
    assert (said[.02]["believe"], said[.02]["kind"]) == (True, "disturbed")


def test_an_alarm_never_changes_with_the_hearing(tmp_path, monkeypatch, at_home):
    kept = []
    for share in (.98, .1):
        ctx = _scan(monkeypatch, tmp_path, share)
        ctx.store.add_finding("blue.esp_sensor", "deauth_flood_src", "high", sim.ROUTER,
                              "Devices are being disconnected", "forged", tags=["wireless"])
        before = json.dumps(vars(ctx.store.findings()[0]), default=str)
        said = _run(ctx)
        assert json.dumps(vars(ctx.store.findings()[0]), default=str) == before
        kept.append((said, ctx.store.to_dict()))
    for _said, run in kept:
        (block,) = sections(run)
        assert "No Wi-Fi attack" not in block["lead"] and "whether" not in block["lead"]


def test_the_grade_and_the_counts_are_the_same_with_and_without(tmp_path, monkeypatch, at_home):
    shown, runs = [], []
    for check in (False, True):
        ctx = _scan(monkeypatch, tmp_path, .2)
        ctx.store.annotate("network", {"gateway": "192.0.2.1"})
        ctx.store.add_asset("192.0.2.1", mac=sim.ROUTER, alive=True, open_ports=[23])
        ctx.store.add_finding("red.recon_nmap", "open_service", "high", "192.0.2.1", "Telnet")
        if check:
            _run(ctx)
            assert len(ctx.store.findings()) == 2
        ctx.store.run.finished_at = "2027-01-15T08:10:00+00:00"
        runs.append(run := ctx.store.to_dict())
        context = report_engine.build_context(run)
        shown.append((findings.severity_counts(run["findings"]),
                      {k: v for k, v in context.items() if "grade" in k or "score" in k}))
    assert shown[0] == shown[1]
    same = compute_changes(runs[0], runs[0])
    for now, before in ((runs[1], runs[0]), (runs[0], runs[1])):
        assert compute_changes(now, before) == same


@pytest.mark.parametrize("recorded, outcome", [(True, "ran"), (False, "skipped")])
def test_the_step_in_a_real_run(tmp_path, monkeypatch, at_home, recorded, outcome):
    """Without any other radio step it is not dropped, and it says itself what became of it."""
    monkeypatch.setattr(ear_check, "_now", time.time)
    monkeypatch.setattr(known, "wifi_ifaces", lambda: ["wlan9"])
    at_home.reading = Reading(False)
    rec.recording(tmp_path / "a.kismet", .2, begin=time.time())
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        f"ears: {{steps: [{'blue.kismet_monitor, ' if recorded else ''}blue.ear_check]}}\n")
    (tmp_path / "workflows" / "triggers.yaml").write_text("rules: []\n")
    store = orchestrator.run_workflow("ears", "", config=Config(
        root=tmp_path, kismet_db=str(tmp_path / "a.kismet") if recorded else ""))
    step = next(s for s in store.run.stats["steps"] if s["module"] == "blue.ear_check")
    assert step["status"] == outcome
    assert ("ears" in record.of(store.to_dict())) == recorded


def test_is_there_any_radio(tmp_path, monkeypatch):
    monkeypatch.setattr(known, "wifi_ifaces", lambda: [])
    ok, why = EarCheck().is_available(_context(tmp_path))
    assert not ok and why.startswith("there is no radio to check")
    assert EarCheck().is_available(_context(tmp_path, kismet_db="x")) == (True, "")
    monkeypatch.setattr(known, "wifi_ifaces", lambda: ["wlan9"])
    assert EarCheck().is_available(_context(tmp_path)) == (True, "")
    monkeypatch.setattr(known, "wifi_ifaces", lambda: 1 / 0)
    assert EarCheck().is_available(_context(tmp_path))[0] is False


def test_a_fault_costs_only_this_step(tmp_path, monkeypatch):
    monkeypatch.setattr(known, "home", lambda config: 1 / 0)
    ctx = _context(tmp_path)
    assert _run(ctx) == {}
    assert [f.type for f in ctx.store.findings()] == ["module_error"]


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def _reported(ctx) -> tuple:
    context = report_engine.build_context(ctx.store.to_dict())
    (block,) = context["radio"]
    return block, report_engine.render_html(context), report_engine.render_markdown(context)


def test_the_block_with_all_ears(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .97, seconds=2520)
    ctx.store.set("rf.sweeps", [_sweep(), _sweep()])
    _kismet(ctx)
    _run(ctx)
    block, html, text = _reported(ctx)
    assert block["title"] == "How well the box could hear"
    assert block["lead"].startswith("No Wi-Fi attack was heard on channel 6 in 42 minutes. The big "
                                    "antenna heard 97 of 100 calls of your router")
    assert [r[:4] for r in block["rows"]] == [
        ["Big antenna", "97 of 100 (23,871 of 24,609)", "42 minutes on channel 6", "−53\u00a0dBm"],
        ["USB adapter", "about 8 of 10", "7 seconds on channel 6", "−61\u00a0dBm"],
        ["Pi's own Wi-Fi", "not counted", "", "−64\u00a0dBm"],
        ["Small radios", "not counted", "asked 2 times", ""]]
    assert "(beacons)" in block["notes"][0]
    for shown in (html, text):
        assert "97 of 100 (23,871 of 24,609)" in shown and "about 8 of 10" in shown


def test_the_block_without_a_number(tmp_path, monkeypatch, at_home):
    monkeypatch.setattr(ear_check, "_now", lambda: rec.START + 2520)
    monkeypatch.setattr(client, "live", lambda config: client.Live(True, "", board={
        "addition": False}))
    ctx = _context(tmp_path)
    ctx.store.annotate("rf", _rf(2520))
    _run(ctx)
    block, html, _text = _reported(ctx)
    assert block["lead"] == "The big antenna listened for 42 minutes on channel 6. How much it " \
                            "missed is not known: it needs the radio addition on the board."
    assert block["notes"] == [] and "it needs the radio addition" in html


def test_the_block_when_it_heard_badly(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .31)
    ctx.store.set("rf.sweeps", [_sweep(without=1, ok=False)])
    _run(ctx)
    block, _html, _text = _reported(ctx)
    assert "could not hear well enough to say whether there was a Wi-Fi attack" in block["lead"]
    assert block["lead"].endswith("Put the box nearer to the router and scan again.")
    assert block["level"] == "warn"
    assert block["rows"][-1][-1] == "Small radio 1 does not answer. Check its wires."
    assert len(block["notes"]) == 1                        # which is not said a second time


def test_a_sweep_that_cannot_be_believed_is_a_note(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .97)
    ctx.store.set("rf.sweeps", [_sweep("ghost_energy")])
    _run(ctx)
    block, _html, _text = _reported(ctx)
    assert block["rows"][-1][-1] == "Both answered. They notice strong signals only."
    assert "but the Wi-Fi works as always" in block["notes"][-1]


@pytest.mark.parametrize("damaged", [
    {}, {"ears": 5}, {"ears": []}, {"ears": ["x", {}]}, {"ears": [{"key": "board", "share": "x"}]},
    {"ears": [{"key": "board", "share": .9, "seconds": "x", "heard": None, "worst": 3}],
     "before": 7, "sweep": "x", "since": None},
    {"ears": [{"key": "board", "share": float("inf"), "seconds": -4, "channel": [1]}]}])
def test_a_damaged_record_does_not_cost_the_report(damaged):
    run = {"run_id": "2027-01-15_08-00_test_000001", "workflow": "wireless_survey",
           "started_at": "2027-01-15T08:00:00Z", "findings": None, "assets": [],
           "stats": {"radio": {"ears": damaged}}}
    assert "cannot be shown" not in str(sections(run))
    run["findings"] = []
    assert report_engine.render_html(report_engine.build_context(run))


def test_what_stands_in_a_record_is_never_html(tmp_path, monkeypatch, at_home):
    ctx = _scan(monkeypatch, tmp_path, .97)
    _run(ctx)
    ctx.store.annotation("radio")["ears"]["ears"][0]["words"] = "<img src=x onerror=alert(1)>"
    _block, html, text = _reported(ctx)
    assert "<img src=x" not in html and "<img src=x" not in text


def test_a_run_without_a_record_has_no_block():
    run = {"run_id": "x", "findings": [], "assets": [], "stats": {}}
    assert sections(run) == []


def test_no_word_promises_too_much(tmp_path, monkeypatch, at_home):
    told = []
    for share in (.97, .7, .3, .05, 0.0):
        ctx = _scan(monkeypatch, tmp_path, share)
        ctx.store.set("rf.sweeps", [_sweep("ghost_energy")])
        _kismet(ctx)
        said = _run(ctx)
        assert len(said["headline"]) <= 34
        told += [json.dumps(said, ensure_ascii=False), str(sections(ctx.store.to_dict()))]
        told += [f.title + f.detail for f in ctx.store.findings()]
    for word in ("safe", "all clear", "OK", "%", "packet", "nRF24", "ESP"):
        assert not any(word in t for t in told), word


# --------------------------------------------------------------------------- #
# 5 GHz: the stick counted along, or the report says that nobody did
# --------------------------------------------------------------------------- #
def _both(place, channel=36):
    """The router of the own network has a radio on 5 GHz too."""
    place.home = replace(place.home, points={
        **place.home.points, ROUTER_5: known.Point(ROUTER_5, sim.OWN_NAME, channel, "router")})


def _with_far(monkeypatch, root, share, far, seconds=600):
    ctx = _scan(monkeypatch, root, share, seconds)
    rows = client.ask(None, "ears", "window").data["rows"]
    high = {**rows[0], "bssid": ROUTER_5, "channel": 36, "share": far,
            "heard": round(far * rows[0]["wanted"]), "signal": -60}
    monkeypatch.setattr(client, "ask", lambda *a, **k: client.Answer(
        True, "", {"rows": rows if share else [], "far": [high]}))
    return ctx


def test_the_stick_has_its_own_row(tmp_path, monkeypatch, at_home):
    _both(at_home)
    ctx = _with_far(monkeypatch, tmp_path, .97, .92)
    said = _run(ctx)
    row = _ears(said)["far"]
    assert (row["channel"], row["share"], row["signal"]) == (36, .92, -60)
    assert row["name"].startswith("Stick for 5") and said["headline"].startswith("Hears well: 97")
    assert ctx.store.findings() == [] and ROUTER_5 not in json.dumps(said)


def test_a_stick_that_missed_most_is_a_finding_of_its_own(tmp_path, monkeypatch, at_home):
    _both(at_home)
    ctx = _with_far(monkeypatch, tmp_path, .97, .3)
    _run(ctx)
    (f,) = ctx.store.findings()
    assert f.title == "The stick for 5 GHz heard only 30 of 100 calls of your router"
    assert "ear:far" in f.tags and f.evidence.startswith("ear=far channel=36")
    assert "antenna's plug" not in f.detail, "a stick has none"


def test_the_stick_speaks_when_nothing_counted_on_2_4_ghz(tmp_path, monkeypatch, at_home):
    _both(at_home)
    ctx = _with_far(monkeypatch, tmp_path, 0, .92)
    said = _run(ctx)
    assert said["headline"].startswith("On 5\u00a0GHz: hears well") and said["level"] == "good"


@pytest.mark.parametrize("wifi, words", [
    (None, NO_EAR["5"]),
    ({"bands": {"2.4": "listened", "5": "searched"}}, ONLY_SEARCHED["5"]),
    ({"bands": {"2.4": "listened", "5": "listened"}},
     "Your router's calls were not counted there.")])
def test_nobody_on_5_ghz_is_said_where_the_own_network_is(
        tmp_path, monkeypatch, at_home, wifi, words):
    World(tmp_path, monkeypatch).plug("wlan0", STICK_24)
    _both(at_home)
    ctx = _scan(monkeypatch, tmp_path, .97)
    if wifi:
        ctx.store.annotate("wifi", wifi)
    row = _ears(_run(ctx))["far"]
    assert (row["name"], row["words"], row["share"]) == ("5\u00a0GHz", words, None)
    at_home.home = home()
    assert "far" not in _ears(_run(_scan(monkeypatch, tmp_path, .97))), "as before 5 GHz"


def test_kismets_adapter_on_5_ghz_has_a_row(tmp_path, monkeypatch, at_home):
    _both(at_home)
    ctx = _scan(monkeypatch, tmp_path, .97)
    _kismet(ctx)
    ctx.store.set("wifi.beacons", {**ctx.store.get("wifi.beacons"), ROUTER_5: {
        "channel": 36, "heard": 40, "wanted": 70, "seconds": 7, "signal": -66, "about": True}})
    ears = _ears(_run(ctx))
    assert list(ears) == ["board", "adapter", "adapter5", "link"]
    assert ears["adapter5"]["channel"] == 36 and ears["adapter5"]["about"]
    assert ears["adapter"]["channel"] == 6 and "far" not in ears


def test_the_report_shows_the_rows_of_5_ghz(tmp_path, monkeypatch, at_home):
    _both(at_home)
    ctx = _with_far(monkeypatch, tmp_path, .97, .92)
    _run(ctx)
    (block,) = sections(ctx.store.to_dict())
    assert [r[0] for r in block["rows"]][1] == "Stick for 5\u00a0GHz"
    assert block["rows"][1][1].startswith("92 of 100") and "channel 36" in block["rows"][1][2]
    assert block["lead"].endswith("On 5\u00a0GHz the stick heard 92 of 100.")
    ctx = _with_far(monkeypatch, tmp_path, .97, .2)
    _run(ctx)
    assert "may be missing" in sections(ctx.store.to_dict())[0]["lead"]
