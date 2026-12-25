# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""ml.air_recogniser and its part of the report. The bridge is the real one (LinkPublisher), the
board behind it is invented, and time moves only when the module waits. Nothing here opens a
port or asks this machine about its network."""
from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest

from core import esp_link
from core.config import Config
from core.context import RunContext
from core.events import EventBus
from core.findings import finding_class, severity_counts
from core.hardware import build_hardware
from core.log import get_logger
from core.radio import air_box, air_rules, air_watch, air_words
from core.radio import known as known_mod
from core.radio.known import Home, Link
from core.schema import RunResult
from core.store import Store
from plugins.blue import esp_sensor
from plugins.blue.esp_sensor import EspSensor
from plugins.ml import air_recogniser as mod
from plugins.ml.air_recogniser import AirRecogniser
from reporting import report_engine
from reporting.radio import sections
from tests.radio import helpers
from tests.radio.air_frames import Air, damaged
from tests.radio.test_air_model import exam, file, install

PORT = "/dev/fake"
HEARTBEAT = {"t": "heartbeat", "mode": "sniffer", "channel": 6, "uptime_ms": 50_000,
             "frames_seen": 1234, "dropped": 0, "wifi_connected": False, "detections_total": 0}
ASK, STATE = esp_link.request_command, esp_link.link_state     # every world wraps the real ones


class World:
    """One run, the dashboard's bridge and the board behind it."""

    def __init__(self, tmp_path, monkeypatch, bridge=True, **config):
        self.mono, self.wall, self.sent, self.outbox = 100.0, time.time(), [], []
        self.air, self.scene, self.state = Air(3), {}, "standby"
        self.frames, self.after = None, {}     # given frames; {number of sweeps: do this}
        self.stop = False
        cfg = Config(root=tmp_path, esp_serial_port=PORT)
        for key, value in config.items():
            setattr(cfg, key, value)
        run = RunResult(run_id="20270115T080000_test_000001", workflow="wireless_survey",
                        target="", started_at=esp_link.iso_utc(self.wall))
        self.store = Store(run, tmp_path / "data" / "results" / "run.json")
        self.ctx = RunContext(target="", workflow="wireless_survey", config=cfg,
                              store=self.store, log=get_logger("sentinel.test"),
                              hw=build_hardware(cfg), events=EventBus(),
                              should_stop=lambda: self.stop)
        self._time(monkeypatch)
        self.pub = esp_link.LinkPublisher(cfg, PORT, self._send, clock=lambda: self.wall,
                                          mono=lambda: self.mono)
        if bridge:
            self.pub.connected()
            self.pub.frame(HEARTBEAT)
            self.mono, self.wall = self.mono + 1.2, self.wall + 1.2
            self.pub.tick()

    def _time(self, monkeypatch):
        monkeypatch.setattr(esp_link, "request_command", lambda cfg, cmd, **kw: ASK(cfg, cmd, **{
            **kw, "sleep": self.turn, "mono": lambda: self.mono, "clock": lambda: self.wall}))
        monkeypatch.setattr(esp_link, "link_state", lambda cfg, port="", now=None: STATE(
            cfg, port, now=self.wall if now is None else now))
        for module in (mod, esp_sensor):
            monkeypatch.setattr(module, "_now", lambda: self.wall)
            monkeypatch.setattr(module, "_monotonic", lambda: self.mono)
        monkeypatch.setattr(esp_sensor, "_sleep", self.turn)
        monkeypatch.setattr(esp_sensor, "_wifi_links", lambda: [])
        monkeypatch.setattr(esp_sensor, "_own_macs", lambda: set())
        monkeypatch.setattr(esp_sensor, "_router", lambda: ("", ""))

    def turn(self, seconds):
        """The module waits; meanwhile the board answers."""
        self.mono, self.wall = self.mono + max(seconds, .1), self.wall + max(seconds, .1)
        frames, self.outbox = self.outbox, []
        for frame in frames:
            self.pub.frame(frame)
        self.pub.tick()

    def _send(self, command):
        self.sent.append(command)
        verb, _, passes = command.partition(" ")
        if verb in ("scan", "search"):
            count = sum(c.startswith("scan 10") for c in self.sent)
            for change in [self.after.pop(count)] if count in self.after else []:
                change()
            frame = self.frames.pop(0) if self.frames else self.air.frame(
                int(passes), **self.scene)
            if frame is not None:
                self.outbox.append({**frame, "t": f"{verb}_result"})
        elif self.state:
            self.outbox.append({"t": f"{verb}_result", "state": self.state, "modules": []})
        return True

    def run(self):
        AirRecogniser().run(self.ctx)
        return self.said

    @property
    def said(self):
        return (self.store.annotation("radio") or {}).get("air")

    def findings(self, kind=None):
        return [f for f in self.store.findings() if kind in (None, f.type)]

    def report(self):
        """(HTML, Markdown) of this run."""
        return pages(json.loads(json.dumps(self.store.to_dict())))


def pages(run):
    context = report_engine.build_context(run)
    return report_engine.render_html(context), report_engine.render_markdown(context)


@pytest.fixture(autouse=True)
def own_home(monkeypatch):
    """The box is at home on channel 6 and sends next to nothing itself."""
    monkeypatch.setattr(known_mod, "home", lambda config: helpers.home())
    monkeypatch.setattr(air_box.Sending, "share", lambda self, mono: .001)


@pytest.fixture
def world(tmp_path, monkeypatch):
    return lambda **more: World(tmp_path, monkeypatch, **more)


def names(said):
    return {x["name"]: x["sure"] for x in said["labels"]}


def sums(scene=None, seed=5):
    """What blue.esp_sensor leaves behind: two long sweeps."""
    air = Air(seed)
    return [air.frame(50, **scene or {}), air.frame(20, **scene or {})]


# --------------------------------------------------------------------------- #
# with the bridge
# --------------------------------------------------------------------------- #
def test_it_looks_fifteen_times_and_names_what_it_hears(world):
    w = world()
    said = w.run()
    assert w.sent == ["status", *["scan 10"] * 15, "status"]
    assert set(names(said)) == {"Wi-Fi, channel 6", "Bluetooth in the background"}
    assert set(names(said).values()) <= {"sure", "likely"}
    assert said["state"] == "ok" and said["why"] == "" and said["reason"] == ""
    assert (said["looks"], said["passes"], said["level"]) == (15, 150, "none")
    assert 1 <= said["seconds"] <= 30
    assert said["until"] - said["since"] == pytest.approx(said["seconds"], abs=.6)
    assert said["by"] == f"rules {air_rules.RULES}" and not w.findings()
    assert len(json.dumps(said)) < 2000


@pytest.mark.parametrize("scene, name, sure", [
    ({"oven": True}, "Microwave oven", "maybe"), ({"music": True}, "Bluetooth in use", "maybe"),
    ({"steady": 2465}, "Steady signal", "likely")])
def test_known_senders_get_their_careful_word(world, scene, name, sure):
    w = world()
    w.scene = scene
    assert names(w.run())[name] == sure


def test_a_quiet_band_is_no_name_and_no_promise(world):
    w = world()
    w.scene = {"quiet": True}
    said = w.run()
    assert said["labels"] == [] and said["headline"] == "Nothing strong"
    html, text = w.report()
    assert "and heard nothing strong." in text and "Only strong, near senders show" in html


@pytest.mark.parametrize("scene, reason, headline", [
    ({"full": .6}, "full", "The band is full"), ({"stuck": True}, "disagree", "No names now")])
def test_without_a_name_the_reason_stands_there(world, scene, reason, headline):
    w = world()
    w.scene = scene
    said = w.run()
    assert (said["reason"], said["headline"], said["labels"]) == (reason, headline, [])
    assert said["why"] == air_words.say(reason, False)["about"] and said["level"] == "note"
    assert not w.findings()


def test_one_long_look_is_told_as_one(world):
    w = world(bridge=False)
    w.store.set("rf.sweeps", sums()[:1])
    assert w.run()["why"] == mod.ONE_LOOK and "one long look, about" in w.report()[1]


def test_strong_signals_without_a_name_are_not_nothing(world):
    w = world()
    w.frames = [w.air.frame(quiet=True, download=11 if i < 3 else None) for i in range(15)]
    said = w.run()
    assert (said["labels"], said["headline"], said["level"]) == ([], "No names now", "none")
    text = w.report()[1]
    assert "and heard strong signals that it cannot name." in text and "nothing strong" not in text


def test_two_deaf_radios_are_not_a_quiet_band(world, monkeypatch):
    monkeypatch.setattr(air_box.Sending, "share", lambda self, mono: .03)
    w = world()
    w.scene = {"deaf": True}
    assert w.run()["reason"] == "deaf" and "nothing strong" not in w.report()[1]


def test_a_radio_that_hears_nothing_beside_one_that_does_is_told(world):
    w = world()
    w.frames = [w.air.frame() for _ in range(15)]
    for frame in w.frames:
        frame["modules"][1]["hits"] = []
    assert w.run()["reason"] == "disagree"


def test_on_5_ghz_the_box_is_not_blamed(world, monkeypatch):
    monkeypatch.setattr(air_box.Sending, "share", lambda self, mono: .3)
    link = Link("wlan9", "00:00:5E:00:53:01", "x", None, 5180, -50, True)
    monkeypatch.setattr(known_mod, "home", lambda config: replace(helpers.home(), link=link))
    w = world()
    w.scene = {"full": .4}
    assert w.run()["reason"] == "full"


def test_a_setting_in_which_no_oven_shows_says_so(world):
    w = world()
    assert w.run()["note"] == ""
    w = world()
    w.scene = {"wide": True, "oven": True}
    assert "Microwave oven" not in names(w.run())
    assert air_words.NO_OVEN in w.report()[1]


def test_a_lit_band_is_blamed_on_the_box_when_it_sends_much(world, monkeypatch):
    monkeypatch.setattr(air_box.Sending, "share", lambda self, mono: .3)
    w = world()
    w.scene = {"full": .4}
    assert w.run()["reason"] == "own"


def test_one_silent_radio_keeps_the_names_and_says_so(world):
    w = world()
    w.scene = {"one_dead": True}
    said = w.run()
    assert said["reason"] == "one" and "Wi-Fi, channel 6" in names(said)
    assert "One of the two radios does not answer." in w.report()[1]


@pytest.mark.parametrize("scene", [{}, {"download": 11}, {"music": True}, {"oven": True},
                                   {"steady": 2465}, {"full": .6}, {"one_dead": True}])
def test_the_live_picture_says_the_same_about_the_same_rows(world, scene):
    air = Air(11)
    frames = [air.frame(**scene) for _ in range(15)]
    w = world()
    w.frames = list(frames)
    said, watch = w.run(), air_watch.Watch()
    for n, frame in enumerate(frames):
        watch.add(air_rules.read_row(frame, 10, .001), float(n), (6,))
    assert watch.reason == said["reason"]
    assert {x["name"] for x in air_words.shown(watch.labels, 6)} == set(names(said))


def test_the_channels_are_those_that_airodump_read_not_kismets(world):
    w = world()
    w.scene = {"download": 11}
    w.store.add_asset(ip="00:00:5E:00:53:A1", kind="wifi_ap", channel="11",
                      extra={"observed_by": "kismet"})
    assert names(w.run())["Wi-Fi, channel 11"] != "sure"
    w.store.add_asset(ip="00:00:5E:00:53:B1", kind="wifi_ap", channel="11",
                      extra={"observed_by": "airodump-ng"})
    assert names(w.run())["Wi-Fi, channel 11"] == "sure"


def test_odd_channels_of_other_steps_do_no_harm(world):
    w = world()
    for n, channel in enumerate(("", "x", "36", "-1", "6 ", "\u0664", "1e3")):
        w.store.add_asset(ip=f"00:00:5E:00:53:{n:02d}", kind="wifi_ap", channel=channel,
                          extra={"observed_by": "airodump-ng"})
    w.store.annotate("rf", {"lab_wifi": {"channel": [6]}})
    assert "Wi-Fi, channel 6" in names(w.run())


def test_the_own_channel_can_come_from_the_sensors_step(world, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: Home(ready=True))
    w = world()
    w.scene = {"download": 6}
    w.store.annotate("rf", {"lab_wifi": {"channel": 6, "network": "Lab-WiFi", "busy_pct": 3}})
    said = w.run()
    assert names(said)["Wi-Fi, channel 6"] == "sure"
    assert "Your network is on it" in said["labels"][0]["about"]


# --------------------------------------------------------------------------- #
# the one finding
# --------------------------------------------------------------------------- #
def _with_model(w, tmp_path):
    install(tmp_path, file("oven", exam={"oven": exam()}))
    w.scene = {"oven": True}


def test_an_oven_over_the_own_channel_is_one_finding(world, tmp_path, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: helpers.home(channel=9))
    w = world()
    _with_model(w, tmp_path)
    said = w.run()
    found, = w.findings()
    assert names(said)["Microwave oven"] == "likely" and said["level"] == "note"
    assert (found.type, found.severity, found.target) == ("radio_air_disturber", "info",
                                                          "2.4 GHz")
    assert "channel 9" in found.detail and "own_channel=9" in found.evidence
    assert "kind=oven" in found.evidence and {"radio", "air"} <= set(found.tags)
    assert said["by"].endswith("and model 2027-01-20")
    assert finding_class(vars(found)) == "wireless"        # it is graded as no weakness
    html, text = w.report()
    assert "microwave oven lies over the channel of your Wi-Fi" in html
    assert "fixed rules, and a model that was trained on 2027-01-20" in text


def test_an_oven_beside_the_own_channel_is_none(world, tmp_path, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: helpers.home(channel=1))
    w = world()
    _with_model(w, tmp_path)
    assert names(w.run())["Microwave oven"] == "likely" and not w.findings()


def test_maybe_is_never_a_finding(world, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: helpers.home(channel=9))
    w = world()
    w.scene = {"oven": True}
    assert names(w.run())["Microwave oven"] == "maybe" and not w.findings()


def test_without_an_own_channel_nothing_is_disturbed(world, tmp_path, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: Home(ready=True))
    w = world()
    _with_model(w, tmp_path)
    assert names(w.run())["Microwave oven"] == "likely" and not w.findings()


def test_a_bad_model_file_leaves_the_names_of_the_rules(world, tmp_path):
    install(tmp_path, "{")
    w = world()
    w.scene = {"oven": True}
    said = w.run()
    assert names(said)["Microwave oven"] == "maybe" and said["by"] == f"rules {air_rules.RULES}"


# --------------------------------------------------------------------------- #
# when it cannot look
# --------------------------------------------------------------------------- #
def _not_looked(w, why):
    said = w.said
    assert said["state"] == "unavailable" and said["labels"] == []
    assert said["why"] == f"The air was not looked at in this scan: {why}."
    assert said["headline"] == "Not looked at" and said["looks"] == 0
    skipped, = w.findings()
    assert skipped.type == "skipped" and why in skipped.detail
    html, text = w.report()
    assert "The air was not looked at in this scan" in html
    assert "The air was not looked at in this scan" in text


def test_radios_in_use_are_left_alone(world):
    w = world()
    w.state = "running"
    w.run()
    assert w.sent == ["status"]
    _not_looked(w, mod.IN_USE)


def test_radios_that_somebody_starts_to_use_meanwhile_void_the_rows(world):
    w = world()
    w.after = {8: lambda: setattr(w, "state", "running")}
    w.run()
    _not_looked(w, mod.IN_USE)


@pytest.mark.parametrize("scene, why", [({"narrow": True}, mod.UNUSABLE["few"])])
def test_a_few_channels_are_not_the_band(world, scene, why):
    w = world()
    w.scene = scene
    w.run()
    assert w.sent.count("scan 10") == 1
    _not_looked(w, why)


def test_two_radios_that_do_not_answer(world):
    w = world()
    frame = Air(1).frame()
    w.frames = [{**frame, "modules": [{**m, "ok": False, "hits": []} for m in frame["modules"]]}]
    w.run()
    _not_looked(w, mod.UNUSABLE["silent"])


def test_a_board_that_does_not_answer_is_asked_twice(world):
    w = world()
    w.state = ""
    begun = w.mono
    w.run()
    assert w.sent == ["status", "status"] and w.mono - begun < 15
    _not_looked(w, mod.NO_ANSWER)


def test_two_lost_answers_end_the_looking(world):
    w = world()
    w.frames = [Air(n).frame() for n in range(4)] + [None] * 12
    w.run()
    assert w.sent.count("scan 10") == 6 and w.mono - 100 < 40
    _not_looked(w, mod.NO_ANSWER)


def test_ten_rows_are_enough_when_the_board_falls_silent(world):
    w = world()
    w.frames = [Air(n).frame() for n in range(12)] + [None] * 3
    said = w.run()
    assert said["state"] == "ok" and said["looks"] == 12 and "Wi-Fi, channel 6" in names(said)


@pytest.mark.parametrize("bad", damaged())
def test_damaged_answers_do_no_harm(world, bad):
    w = world()
    w.frames = [dict(bad) for _ in range(3)]
    w.run()
    assert w.said["state"] == "unavailable" and not w.findings("module_error")


def test_stop_ends_it_at_once(world):
    w = world()
    w.after = {4: lambda: setattr(w, "stop", True)}
    begun = w.mono
    w.run()
    assert w.sent.count("scan 10") == 4 and w.mono - begun < 10
    _not_looked(w, mod.STOPPED)


def test_another_setting_of_the_board_begins_a_new_window(world):
    w = world()
    w.after = {4: lambda: w.scene.update(wide=True)}
    said = w.run()
    assert said["looks"] == 12 and said["state"] == "ok"


def test_a_setting_that_changes_late_leaves_too_few_rows(world):
    w = world()
    w.after = {10: lambda: w.scene.update(wide=True)}
    w.run()
    _not_looked(w, mod.CHANGED)


def test_an_error_costs_only_this_step(world, monkeypatch):
    def broken(config):
        raise RuntimeError("no address book")
    monkeypatch.setattr(known_mod, "home", broken)
    w = world()
    w.run()
    error, = w.findings()
    assert error.type == "module_error" and "no address book" in error.detail


# --------------------------------------------------------------------------- #
# without the dashboard: the sums of the run
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("scene", [{}, {"music": True}, {"oven": True}, {"steady": 2465}])
def test_two_sums_name_only_what_stays_at_its_place(world, scene):
    w = world(bridge=False)
    w.store.set("rf.sweeps", sums(scene))
    assert AirRecogniser().is_available(w.ctx) == (True, "")
    said = w.run()
    assert w.sent == [] and said["state"] == "ok"
    assert {x["kind"] for x in said["labels"]} <= {"wifi", "beacons", "steady", "unknown"}
    assert set(names(said).values()) <= {"likely", "maybe", ""} and names(said)
    assert (said["looks"], said["passes"], said["seconds"]) == (0, 70, 3)
    assert said["why"] == mod.LONG_LOOKS and not w.findings()
    html, text = w.report()
    assert "There were only long looks at the band." in html and "2 long looks, about 3" in text
    assert "0 times" not in text


def test_an_oven_in_the_sums_is_unknown_not_nothing(world):
    w = world(bridge=False)
    w.store.set("rf.sweeps", sums({"oven": True}))
    said = w.run()
    assert "Unknown sender" in names(said) and "nothing strong" not in w.report()[1]


def test_a_full_band_in_the_sums_has_no_name(world):
    w = world(bridge=False)
    w.store.set("rf.sweeps", sums({"full": .6}))
    said = w.run()
    assert said["reason"] == "full" and said["labels"] == [] and not w.findings()
    assert "Every channel is busy at once" in said["why"]


def test_the_sums_help_when_the_looks_fail(world):
    w = world()
    w.store.set("rf.sweeps", sums())
    w.frames = [None, None]
    said = w.run()
    assert said["passes"] == 70 and "Wi-Fi, channel 6" in names(said) and not w.findings()


@pytest.mark.parametrize("sweeps", [None, [], "x", [None, 7, {}], [Air(1).frame(narrow=True)]])
def test_without_link_and_sums_it_says_why(world, sweeps):
    w = world(bridge=False)
    w.store.set("rf.sweeps", sweeps)
    w.run()
    _not_looked(w, mod.NO_LINK)


def test_when_it_is_available(world):
    ask = AirRecogniser().is_available
    assert ask(world().ctx) == (True, "")
    ok, why = ask(world(esp_active_sweep=False).ctx)
    assert not ok and why == "the sweeps of the 2.4 GHz band are switched off for this run"
    ok, why = ask(world(radio_enabled=False).ctx)
    assert not ok and "SENTINEL_RADIO=0" in why


def test_it_is_not_available_without_link_and_sums(world):
    w = world(bridge=False)
    ok, why = AirRecogniser().is_available(w.ctx)
    assert not ok and why == ("needs the dashboard's connection to the sensor board, or a sweep "
                              "made earlier in the same scan")
    assert w.sent == []


# --------------------------------------------------------------------------- #
# beside the sensor's own step
# --------------------------------------------------------------------------- #
def _sensor(w):
    """blue.esp_sensor, whose two sweeps are the same in every world."""
    w.frames = sums()
    EspSensor().run(w.ctx)
    return w.store.annotation("rf")


def test_a_picture_before_the_scan_does_not_colour_it(tmp_path, monkeypatch):
    settings = {"esp_lookback_seconds": 600, "esp_listen_seconds": 0}
    plain = _sensor(World(tmp_path / "a", monkeypatch, **settings))
    w = World(tmp_path / "b", monkeypatch, **settings)
    w.scene, rows = {"full": .7}, []
    for _ in range(120):                       # as the engine asks for the live picture
        assert w.pub.ask("scan 10", lambda ok, why, frame: rows.append(frame))
        w.turn(1.0)
    assert len(rows) == 120
    w.scene = {}
    w.store.run.started_at = esp_link.iso_utc(w.wall)
    rf = _sensor(w)
    assert rf["sweep_passes"] == plain["sweep_passes"] == 70
    assert rf["band_busy_pct"] == plain["band_busy_pct"] and rf["sweeps_ignored"] == 0


def test_both_steps_in_one_run(world):
    w = world(esp_listen_seconds=0)
    before = json.dumps(_sensor(w))
    said = w.run()
    assert json.dumps(w.store.annotation("rf")) == before
    assert said["looks"] == 15 and "Wi-Fi, channel 6" in names(said)
    html, text = w.report()
    assert "What was on the air" in html and "What was on the air" in text
    assert "is in the part “2.4 GHz radio sensor”" in text


def test_nobody_says_jammer_beside_cannot_be_told(world):
    w = world()
    w.scene = {"full": .6}
    w.run()
    for page in w.report():
        said = page[page.index("What was on the air"):]
        said = said[:said.index("All findings")]
        assert "no sender can be told from another" in said and "jam" not in said.lower()
    assert not w.findings("radio_air_disturber")


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def _block(said, **stats):
    """The block of a run with this record."""
    return next((s for s in sections({"stats": {"radio": {"air": said}, **stats}})
                 if s["key"] == "air"), None)


def test_the_block_in_plain_words(world):
    w = world()
    w.scene = {"download": 6}
    said = w.run()
    block, sure = _block(said), names(said)["Bluetooth in the background"]
    assert block["title"] == "What was on the air" and block["level"] == "none"
    assert block["lead"].startswith("While this scan ran, the box looked at the 2.4 GHz band 15 "
                                    "times within ")
    assert block["lead"].endswith("What it heard: Wi-Fi, channel 6 (sure), Bluetooth in the "
                                  f"background ({sure}).")
    assert block["columns"] == ["What it may be", "How sure", "Where"]
    assert block["rows"][1] == ["Bluetooth in the background", sure, "three fixed spots"]
    assert ("Names from", "fixed rules") in block["facts"]
    assert "The names tell the kind of sender, never which device." in block["notes"]
    assert not any("2.4 GHz radio sensor" in n for n in block["notes"])     # it has none here


def test_a_run_without_the_record_has_no_block():
    run = {"stats": {"radio": {"guard": {"state": "ok", "headline": "x"}}}}
    assert all(s["key"] != "air" for s in sections(run))


def test_a_steady_signal_over_the_channel():
    block = _block({"state": "ok", "level": "note", "looks": 15, "seconds": 21, "reason": "",
                    "why": "", "by": "rules 1", "disturber": "steady", "labels": [
                        {"kind": "steady", "name": "Steady signal", "sure": "likely",
                         "from": 2430, "to": 2440}]})
    assert "A steady signal lies over the channel of your Wi-Fi" in block["lead"]
    assert block["level"] == "note" and block["rows"][0][2] == "channels 5 to 6"


@pytest.mark.parametrize("record", [
    {"state": "ok"}, {"state": "ok", "labels": 7}, {"state": "ok", "labels": ["x", {}]},
    {"state": "ok", "looks": "many", "seconds": None, "labels": [{"kind": 5, "name": []}]},
    {"state": "ok", "looks": 1e400, "disturber": {"x": 1}}])
def test_a_damaged_record_does_not_cost_the_report(record):
    run = {"run_id": "r", "workflow": "w", "started_at": "2027-01-15T08:00:00Z", "target": "",
           "findings": [], "assets": [], "stats": {"radio": {"air": record}}}
    assert all("What was on the air" in page for page in pages(run))


def test_names_from_a_file_are_escaped():
    evil = "<img src=x onerror=alert(1)>|`*"
    run = {"run_id": "r", "workflow": "w", "started_at": "2027-01-15T08:00:00Z", "target": "",
           "findings": [], "assets": [], "stats": {"radio": {"air": {
               "state": "ok", "looks": 15, "seconds": 21, "reason": evil, "why": evil,
               "by": f"rules 1 and model {evil}", "headline": evil, "labels": [
                   {"kind": "wifi", "name": evil, "sure": evil, "from": 2428, "to": 2446}]}}}}
    assert not any("<img src=x" in page for page in pages(run))


def test_the_words_promise_nothing(world):
    """No "free", no advice about a channel, no strength in dBm, in every text of this file."""
    texts = [mod.NOT_LOOKED, mod.ONE_LOOK, mod.LONG_LOOKS, mod.NO_LINK, mod.NO_ANSWER, mod.IN_USE, mod.STOPPED,
             mod.CHANGED,
             *mod.UNUSABLE.values(), *(t for row in mod.DISTURBERS.values() for t in row),
             AirRecogniser.manifest.description]
    for scene in ({}, {"quiet": True}, {"full": .6}, {"stuck": True}):
        w = world()
        w.scene = scene
        w.run()
        block = _block(w.said)
        texts += [block["lead"], *block["notes"], *(v for _k, v in block["facts"])]
    for word in ("free", "empty", "quiet", "clean", "best channel", "better channel", "dbm",
                 "camera", "safe", "!"):
        assert not [t for t in texts if word in t.lower()], word


def test_the_finding_counts_for_this_network_as_information(world, tmp_path, monkeypatch):
    monkeypatch.setattr(known_mod, "home", lambda config: helpers.home(channel=9))
    w = world()
    w.store.annotate("network", {"gateway": "192.0.2.1"})
    _with_model(w, tmp_path)
    w.run()
    counts = severity_counts(w.store.to_dict()["findings"])
    assert counts["info"] == 1 and sum(counts.values()) == 1
