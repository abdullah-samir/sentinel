"""Tests for blue.esp_sensor. The serial port, the HTTP endpoint, the clock and `iw` are
fakes; frames use the EXACT ESP JSON schemas (tests/dashboard/fixtures). NO hardware, no
real serial port, no network."""
from __future__ import annotations

import copy
import json
import re
from contextlib import contextmanager
from pathlib import Path

import pytest

from core import esp_link
from core.config import Config
from core.context import RunContext
from core.correlate import evaluate, load_rules
from core.events import EventBus
from core.hardware import build_hardware
from core.kb import KnowledgeBase, RunKB
from core.log import get_logger
from core.radio import files
from core.schema import RunResult, utcnow_iso
from core.store import Store
from plugins.blue import esp_sensor as mod
from plugins.blue.esp_sensor import EspSensor

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "dashboard" / "fixtures"
REAL_WIFI_LINKS = mod._wifi_links                 # the clock fixture replaces it in every test

# --- EXACT ESP schema samples ----------------------------------------------
DET_AGG = ('{"t":"detection","type":"deauth_flood_aggregate","severity":"critical",'
           '"mac":"","ssid":"","channel":6,"uptime_ms":48213,'
           '"evidence":"aggregate deauth/disassoc=42 in 1000ms (thr 30)"}')
DET_SRC = ('{"t":"detection","type":"deauth_flood_src","severity":"high",'
           '"mac":"DE:AD:BE:EF:00:01","ssid":"","channel":6,"uptime_ms":48100,'
           '"evidence":"deauth/disassoc from src=14 in 1000ms (thr 10)"}')
DET_TWIN = ('{"t":"detection","type":"evil_twin","severity":"high",'
            '"mac":"AA:BB:CC:00:11:22","ssid":"CampusWiFi","channel":6,'
            '"uptime_ms":41002,"evidence":"SSID advertised by 2 BSSIDs (thr 2)"}')
HB = ('{"t":"heartbeat","mode":"sniffer","channel":6,"uptime_ms":50000,'
      '"frames_seen":1234,"dropped":0,"wifi_connected":false,"detections_total":3}')
HB_LATE = ('{"t":"heartbeat","mode":"sniffer","channel":6,"uptime_ms":55000,'
           '"frames_seen":1500,"dropped":2,"wifi_connected":false,"detections_total":4}')
BOOT = '{"t":"boot","sensor":"sentinel-esp32-s3","role":"wifi-attack-detection"}'
UNKNOWN_DET = ('{"t":"detection","type":"nonsense_x","severity":"high","mac":"X",'
               '"ssid":"","channel":1,"uptime_ms":1,"evidence":"e"}')
LAB_AP = {"bssid": "02:00:00:00:00:06", "ssid": "LabNet", "mhz": 2437}


def fixture(name):
    return json.loads((FIX / f"{name}_sample.json").read_text(encoding="utf-8"))


def det(**over):
    return {**fixture("detection"), **over}


def sweep(passes=50, *radios, kind="scan_result", channels=80, mode="r"):
    radios = radios or ({}, {})
    return {"t": kind, "mode": mode, "ok": True, "passes": passes, "channels_total": channels,
            "modules": [{"id": n, "name": f"module-{n}", "ok": hits is not None,
                         "status": "ok" if hits is not None else "module not ready",
                         "active_count": len(hits or {}),
                         "hits": [{"ch": m - 2400, "freq": m, "hits": h}
                                  for m, h in (hits or {}).items()]}
                        for n, hits in enumerate(radios, 1)]}


def as_asked(frame, command):
    """The firmware's sweep results carry the number of passes it was asked for; the
    fixtures were recorded with a single one."""
    if frame.get("t") in ("scan_result", "search_result") and frame.get("passes") == 1:
        return {**frame, "passes": int(command.split()[1])}
    return frame


class _AllForged(dict):
    """What blue.kismet_monitor hands over when its frames show a forger, for any address."""

    def get(self, _mac, _default=None):
        return {"verdict": "forged", "frames": 50}


def make_ctx(tmp_path, *, kb=False, frames="forged", **cfg_over):
    """`frames`: what Kismet recorded in this run, {address: verdict}. Most tests here are
    about something else than who sent the disconnect frames, so an attack is one."""
    cfg = Config(root=tmp_path, esp_serial_port="/dev/fake")
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    run = RunResult(run_id="t", workflow="esp_monitor", target="", started_at=utcnow_iso())
    store = Store(run, tmp_path / "t.json")
    ctx = RunContext(target="", workflow="esp_monitor", config=cfg, store=store,
                     log=get_logger("sentinel.test"), hw=build_hardware(cfg),
                     events=EventBus())
    if kb:
        ctx.kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "t")
    if frames:
        store.set("wifi.deauth", _AllForged(any={"verdict": "forged"}) if frames == "forged" else
                  {m: {"verdict": v, "frames": 50} for m, v in frames.items()})
    return ctx


class FakeTime:
    """One clock for the module: reading a silent port or sleeping is what moves it."""

    def __init__(self):
        self.mono, self.wall = 100.0, None

    def advance(self, s):
        s = max(s, 1e-6)                                       # even sleep(0) takes a moment
        self.mono += s
        self.wall += s

    def monotonic(self):
        return self.mono

    def time(self):
        return self.wall


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    import time
    t = FakeTime()
    t.wall = time.time()
    monkeypatch.setattr(mod, "_monotonic", t.monotonic)
    monkeypatch.setattr(mod, "_now", t.time)
    monkeypatch.setattr(mod, "_sleep", t.advance)
    monkeypatch.setattr(mod, "_wifi_links", lambda: [])        # never runs iw
    monkeypatch.setattr(mod, "_own_macs", lambda: set())
    monkeypatch.setattr(mod, "_router", lambda: ("", ""))
    monkeypatch.setattr(mod, "_port_holder", lambda port: "")
    return t


class FakePort:
    """A pyserial stand-in: yields the given lines, then read-timeout ticks. `replies` maps
    a console command's first word to the frames the ESP answers with."""

    def __init__(self, clock, lines=(), replies=None, fail_after=None):
        self.clock = clock
        self.queue = [(ln if isinstance(ln, str) else json.dumps(ln)).encode() + b"\n"
                      for ln in lines]
        self.replies = replies or {}
        self.written = []
        self.closed = False
        self.reads = 0
        self.fail_after = fail_after

    def readline(self):
        self.reads += 1
        if self.fail_after is not None and self.reads > self.fail_after:
            raise OSError("device disconnected")
        if self.queue:
            self.clock.advance(0.01)
            return self.queue.pop(0)
        self.clock.advance(0.5)
        return b""

    def write(self, data):
        self.written.append(data)
        for f in self.replies.get(data.decode().split()[0], []):
            self.queue.append(json.dumps(as_asked(f, data.decode())).encode() + b"\n")
        return len(data)


@pytest.fixture
def serial(monkeypatch, clock):
    """serial(lines, replies=...) -> the FakePort the module will open."""
    def plug(lines=(), **kw):
        port = FakePort(clock, lines, **kw)

        @contextmanager
        def opened(name, baud, read_timeout=0.5):
            try:
                yield port
            finally:
                port.closed = True
        monkeypatch.setattr(mod, "_open_serial", opened)
        return port
    return plug


def _esp_asset(ctx):
    return next(a for a in ctx.store.assets() if a.kind == "esp_sensor")


def detections(ctx):
    return [f for f in ctx.store.findings() if f.type in mod.DETECTION_TYPES]


def of_type(ctx, typ):
    return [f for f in ctx.store.findings() if f.type == typ]


def rf(ctx):
    summary = ctx.store.annotation("rf")
    json.dumps(summary, allow_nan=False)                       # must be plain JSON
    return summary


# --------------------------------------------------------------------------- #
# detections -> findings
# --------------------------------------------------------------------------- #
def test_detections_parse_into_findings(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([BOOT, DET_AGG, DET_SRC, DET_TWIN, HB])
    EspSensor().run(ctx)
    dets = {f.type: f for f in detections(ctx)}
    assert set(dets) == {"deauth_flood_aggregate", "deauth_flood_src", "evil_twin"}
    # offender MAC becomes the target; SSID preserved in detail
    src, twin = dets["deauth_flood_src"], dets["evil_twin"]
    assert src.target == "DE:AD:BE:EF:00:01"
    assert "CampusWiFi" in twin.detail and "ssid:CampusWiFi" in twin.tags
    # ESP relative uptime is kept in evidence, NOT used as the finding time
    assert "uptime_ms=48100" in src.evidence
    assert src.timestamp and src.timestamp.endswith("Z")
    assert port.closed


def test_heartbeats_update_status_without_findings(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([HB, HB_LATE])                        # heartbeats only
    EspSensor().run(ctx)
    assert ctx.store.findings() == []            # heartbeats never create findings
    esp = _esp_asset(ctx)
    assert esp.alive is True
    assert esp.extra["mode"] == "sniffer"
    assert esp.extra["frames_seen"] == 1500      # latest heartbeat wins
    assert esp.extra["heartbeats"] == 2
    assert esp.extra["detections_total"] == 4
    assert rf(ctx)["wifi_frames_seen"] == 1500 - 1234


def test_identical_detections_collapse_with_count_and_times(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([DET_SRC] * 50)
    EspSensor().run(ctx)
    dets = detections(ctx)
    assert len(dets) == 1                        # a flood -> one finding, not 50
    assert "50x" in dets[0].evidence
    assert "50 occurrence" in dets[0].detail
    row = rf(ctx)["detections"][0]
    assert row["count"] == 50 and row["first_seen"] <= row["last_seen"]
    assert re.search(r"first=\S+Z last=\S+Z", dets[0].evidence)


def test_distinct_detections_not_collapsed(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([DET_SRC, DET_AGG, DET_TWIN, det(channel=11), det(channel=1)])
    EspSensor().run(ctx)
    assert len(detections(ctx)) == 5             # different (type, mac, channel) keys


def test_worst_severity_of_a_group_counts(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([det(severity="low"), det(severity="medium"), det(severity="low")])
    EspSensor().run(ctx)
    assert detections(ctx)[0].severity == "medium"


def test_malformed_lines_skipped(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial(["not json {{{", "", "   ", "garbage", UNKNOWN_DET, "[1]", "{" * 3000, DET_SRC])
    EspSensor().run(ctx)                         # must NOT raise
    assert [f.type for f in detections(ctx)] == ["deauth_flood_src"]
    assert _esp_asset(ctx).extra["malformed_lines"] == 5


@pytest.mark.parametrize("junk", [
    {"mac": 12345, "ssid": ["x"], "channel": {"a": 1}, "evidence": None, "severity": 7},
    {"mac": "not-a-mac", "ssid": "\x1b[31m\n\u202eevil", "channel": "abc", "severity": "??"},
    {"mac": None, "ssid": None, "channel": True, "uptime_ms": "later", "evidence": {"x": 1}},
    {"mac": "x" * 9000, "ssid": "y" * 9000, "channel": 10 ** 40, "evidence": "z" * 9000},
    {"channel": float("nan"), "uptime_ms": float("inf"), "rssi": "strong"},
    {"type": ["deauth_flood_src"]}, {"type": None}])
def test_hostile_field_values_never_crash_or_leak(tmp_path, serial, junk):
    ctx = make_ctx(tmp_path)
    serial([{**det(), **junk}, HB])
    EspSensor().run(ctx)
    assert not of_type(ctx, "module_error")
    for f in detections(ctx):
        text = f.target + f.title + f.detail + f.evidence + "".join(f.tags)
        assert text.isprintable() and len(text) < 2500
        assert f.severity in ("info", "low", "medium", "high", "critical")
    rf(ctx)


def test_random_address_flood_is_bounded(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([det(mac=f"02:00:00:00:{n >> 8:02X}:{n & 255:02X}") for n in range(300)]
           + [det(mac="02:00:00:FF:FF:FF")] * 9)
    EspSensor().run(ctx)
    dets = detections(ctx)
    assert len(dets) == mod.MAX_DETECTION_FINDINGS == len(rf(ctx)["detections"])
    assert dets[0].target == "02:00:00:FF:FF:FF"               # the busiest one is not lost
    more = of_type(ctx, "esp_detections_truncated")
    assert len(more) == 1 and "251 more" in more[0].detail and more[0].severity == "info"


# --------------------------------------------------------------------------- #
# lab or neighbour?
# --------------------------------------------------------------------------- #
def relation_tags(f):
    return ({t for t in f.tags if t in ("lab_correlated", "ambient")},
            next(t for t in f.tags if t.startswith("lab_match:")))


@pytest.mark.parametrize("over,links,relation,match,severity", [
    # tied to the lab: the sensor's rating stands
    ({"mac": "02:00:00:00:00:06"}, [LAB_AP], "lab_correlated", "bssid", "critical"),
    ({"mac": "02:00:00:00:00:44"}, [LAB_AP], "lab_correlated", "asset", "critical"),
    ({"mac": "02:00:00:00:00:99"}, [LAB_AP], "lab_correlated", "appliance", "critical"),
    ({"mac": "", "ssid": "LabNet", "channel": 1}, [LAB_AP], "lab_correlated", "ssid", "critical"),
    # only the channel: worth a look, not an alarm
    ({"channel": 6}, [LAB_AP], "lab_correlated", "channel", "medium"),
    # somebody else's
    ({"channel": 11}, [LAB_AP], "ambient", "none", "low"),
    ({"channel": 6, "ssid": "labnet"}, [{**LAB_AP, "mhz": 5180}], "ambient", "none", "low"),
    # the appliance is on Ethernet: it cannot know
    ({"channel": 6}, [], "ambient", "unknown", "medium"),
    ({"mac": "02:00:00:00:00:44"}, [], "lab_correlated", "asset", "critical")])
def test_relation_and_severity(tmp_path, serial, monkeypatch, over, links, relation, match,
                               severity):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(x) for x in links])
    monkeypatch.setattr(mod, "_own_macs", lambda: {"02:00:00:00:00:99"})
    ctx = make_ctx(tmp_path)
    ctx.store.add_asset("10.0.0.44", mac="02:00:00:00:00:44", alive=True)
    ctx.store.add_asset("10.0.0.9", mac="02:00:00:00:00:99", alive=True)
    serial([det(severity="critical", **over)])
    EspSensor().run(ctx)
    f = detections(ctx)[0]
    assert relation_tags(f) == ({relation}, f"lab_match:{match}")
    assert f.severity == severity and "esp_severity:critical" in f.tags
    assert ("lowered" in f.detail) == (severity != "critical")
    assert ("asset:10.0.0.44" in f.tags) == (match == "asset")
    row = rf(ctx)["detections"][0]
    assert (row["relation"], row["severity"]) == (relation, severity)


def test_cap_never_raises_a_severity(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path)
    serial([det(severity="info", mac="02:00:00:00:00:06"), det(severity="low", channel=6)])
    EspSensor().run(ctx)
    assert {f.severity for f in detections(ctx)} == {"info", "low"}


def test_mac_spelling_does_not_matter(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path)
    serial([det(mac="02-00-00-00-00-06")])
    EspSensor().run(ctx)
    f = detections(ctx)[0]
    assert f.target == "02:00:00:00:00:06" and "lab_match:bssid" in f.tags


def test_the_reason_is_given_in_words(tmp_path, serial, monkeypatch):
    """One detection per relation, each explained by its own sentence."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    monkeypatch.setattr(mod, "_own_macs", lambda: {"02:00:00:00:00:99"})
    ctx = make_ctx(tmp_path, wifi_own_networks="02:00:00:00:01:01, Lab-Guest")
    ctx.store.add_asset("10.0.0.44", mac="02:00:00:00:00:44", alive=True)
    said = {
        "02:00:00:00:00:06": "is the access point this appliance is connected to",
        "02:00:00:00:00:07": "is next to that of the lab's access point 02:00:00:00:00:06",
        "02:00:00:00:01:01": "is listed as one of the lab's own access points",
        "02:00:00:00:00:44": "belongs to host 10.0.0.44 in this scan",
        "02:00:00:00:00:46": "is next to that of host 10.0.0.44 in this scan",
        "02:00:00:00:00:99": "is this appliance's own",
        "02:00:00:00:02:01": "heard on the lab network's Wi-Fi channel",
        "02:00:00:00:02:02": "Nothing ties it to this network",
        "LabNet": "is the one this appliance is connected to",
        "Lab-Guest": "is listed as the lab's own"}
    serial([det(mac=mac, channel=11 if mac.endswith("02:02") else 6)
            for mac in said if ":" in mac]
           + [det(type="evil_twin", mac="", ssid=n, channel=1) for n in said if ":" not in n])
    EspSensor().run(ctx)
    found = {f.target: f.detail for f in detections(ctx)}
    assert set(found) == set(said)
    for target, sentence in said.items():
        assert sentence in found[target], target
        assert [w for w in said.values() if w in found[target]] == [sentence]
    # Only the host's very address links the finding to the host.
    assert [f.target for f in detections(ctx) if "asset:10.0.0.44" in f.tags] == [
        "02:00:00:00:00:44"]


def seen_by_wifi_scan(ctx, mac, ssid, channel):
    ctx.store.add_asset(mac, kind="wifi_ap", mac=mac, ssid=ssid, channel=str(channel))


def matches(ctx):
    """{(target, channel): lab_match} of the detections."""
    return {(f.target, next((t[8:] for t in f.tags if t.startswith("channel:")), "")):
            relation_tags(f)[1][10:] for f in detections(ctx)}


def test_other_access_points_of_the_lab_network_count(tmp_path, serial, monkeypatch):
    """The appliance is on 5 GHz; the router's 2.4 GHz side is known from the Wi-Fi scan."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [{**LAB_AP, "mhz": 5180}])
    ctx = make_ctx(tmp_path)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:07", "LabNet", 11)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:08", "Neighbour", 1)
    serial([det(mac="02:00:00:00:00:07"), det(channel=11), det(channel=1),
            det(mac="02:00:00:00:00:08")])
    EspSensor().run(ctx)
    stranger = det()["mac"].upper()
    assert matches(ctx) == {("02:00:00:00:00:07", "6"): "bssid", (stranger, "11"): "channel",
                            (stranger, "1"): "none", ("02:00:00:00:00:08", "6"): "none"}


def test_an_impostor_in_the_wifi_scan_is_not_the_labs_own(tmp_path, serial, monkeypatch):
    """It announces the lab's name; that is what an impostor does."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path, esp_search_sweeps=0)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:06", "LabNet", 6)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:66", "LabNet", 11)
    twin = det(type="evil_twin", mac="02:00:00:00:00:66", ssid="LabNet", channel=11)
    serial([HB, twin, det(mac="02:00:00:00:00:66", channel=11),
            det(mac="02:00:00:00:09:09", channel=11, severity="critical")], replies=answers())
    EspSensor().run(ctx)
    found = {(f.type, f.target): f for f in detections(ctx)}
    f = found["evil_twin", "02:00:00:00:00:66"]
    assert "lab_match:ssid" in f.tags and f.severity == twin["severity"]
    assert "none of its known access points" in f.detail
    assert "is the access point this appliance is connected to" not in f.detail
    f = found["deauth_flood_src", "02:00:00:00:00:66"]         # known by address only
    assert "lab_match:ssid" in f.tags and "announces the lab network's name" in f.detail
    # Its channel is not the lab's either: an unrelated flood there stays a neighbour's.
    f = found["deauth_flood_src", "02:00:00:00:09:09"]
    assert "lab_match:none" in f.tags and f.severity == "low"
    assert rf(ctx)["lab_wifi"]["channel"] == 6


def test_being_next_to_a_neighbour_of_the_lab_proves_nothing(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path)
    for mac in ("02:00:00:00:00:0E", "02:00:00:00:00:16"):     # 8 and 16 away from :06
        seen_by_wifi_scan(ctx, mac, "LabNet", 1)
    serial([det(mac=f"02:00:00:00:00:{n}", channel=11) for n in ("0E", "16", "15")])
    EspSensor().run(ctx)
    assert {target[-2:]: match for (target, _), match in matches(ctx).items()} == {
        "0E": "bssid", "16": "ssid", "15": "none"}


ROUTER = "02:00:00:00:00:05"


@pytest.mark.parametrize("own_networks,scanned,match,words", [
    ("", True, "bssid", "is an access point of host 10.0.0.1 in this scan"),
    ("", False, "asset", "is next to that of host 10.0.0.1 in this scan"),
    ("02-00-00-00-00-06", False, "bssid", "is listed as one of the lab's own")])
def test_wired_appliance_knows_the_labs_access_points(tmp_path, serial, own_networks, scanned,
                                                      match, words):
    """On Ethernet there is no connection to go by, but the router is a scanned host and
    numbers its radios next to its own address."""
    ctx = make_ctx(tmp_path, wifi_own_networks=own_networks)
    ctx.store.add_asset("10.0.0.1", mac=ROUTER, alive=True)
    if scanned:
        seen_by_wifi_scan(ctx, "02:00:00:00:00:06", "LabNet", 6)
    serial([det(mac="02:00:00:00:00:06", severity="critical")])
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert f"lab_match:{match}" in f.tags and "lab_correlated" in f.tags
    assert f.severity == "critical" and words in f.detail


def test_the_listed_network_name_is_the_labs(tmp_path, serial):
    ctx = make_ctx(tmp_path, wifi_own_networks=" LabNet ,, 02:00:00:00:01:01")
    serial([det(type="evil_twin", mac="02:00:00:00:00:66", ssid=n) for n in ("LabNet", "Other")])
    EspSensor().run(ctx)
    assert {f.tags[-1]: relation_tags(f)[1] for f in detections(ctx)} == {
        "ssid:LabNet": "lab_match:ssid", "ssid:Other": "lab_match:none"}


@pytest.mark.parametrize("names", [["Free", "LabNet", "Other"], ["LabNet", "Free", "Other"],
                                   ["Other", "Free", "LabNet"]])
def test_the_order_of_the_names_does_not_matter(tmp_path, serial, monkeypatch, names):
    """One transmitter announcing many networks is one finding, judged by the strongest tie."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [{**LAB_AP, "mhz": 5180}])
    ctx = make_ctx(tmp_path)
    serial([det(type="beacon_ssid_spam", ssid=n, severity="high") for n in names])
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert "lab_match:ssid" in f.tags and "ssid:LabNet" in f.tags and f.severity == "high"
    assert f.evidence.startswith("3x ")


def test_iw_link_output_is_parsed():
    text = ("Connected to 02:00:00:00:00:06 (on wlan0)\n\tSSID: Lab: Net \n\tfreq: 2437.0\n"
            "\tRX: 1 bytes\n\tsignal: -40 dBm\n")
    assert mod._parse_iw_link(text) == {"bssid": "02:00:00:00:00:06", "ssid": "Lab: Net",
                                        "mhz": 2437}
    assert mod._parse_iw_link("Not connected.\n") == mod._parse_iw_link("") == {}
    assert mod._parse_iw_link("Connected to 02:00:00:00:00:06 (on wlan0)\n") == {
        "bssid": "02:00:00:00:00:06", "ssid": "", "mhz": None}


@pytest.mark.parametrize("printed,name", [
    (r"Caf\xc3\xa9 Lab", "Café Lab"), (r"\xe5\xae\x9f\xe9\xa8\x93", "実験"),
    (r"Lab\x5cNet", "Lab\\Net"), (r"LabNet\x20", "LabNet"), (r"Lab\x5cx41", r"Lab\x41"),
    (r"Lab\xff!", "Lab\ufffd!"), (r"Lab\x00\x0aNet", "Lab Net"), (r"Lab\xZZ \x4", r"Lab\xZZ \x4")])
def test_network_names_as_iw_prints_them(tmp_path, serial, monkeypatch, printed, name):
    link = mod._parse_iw_link(f"Connected to 02:00:00:00:00:06 (on wlan0)\n\tSSID: {printed}\n"
                              "\tfreq: 5180\n")
    assert link["ssid"] == name
    # What counts: a twin of that network is recognised by its name.
    monkeypatch.setattr(mod, "_wifi_links", lambda: [link])
    ctx = make_ctx(tmp_path)
    serial([det(type="evil_twin", mac="02:00:00:00:00:66", ssid=name, severity="critical")])
    EspSensor().run(ctx)
    assert "lab_match:ssid" in detections(ctx)[0].tags and detections(ctx)[0].severity == "critical"


@pytest.fixture
def iw(tmp_path, monkeypatch):
    """iw(wlan0=..., wlan1=...): this machine's Wi-Fi adapters and what `iw` says about each,
    as (exit code, output) or an exception."""
    def machine(**adapters):
        net = tmp_path / "net"
        (net / "eth0").mkdir(parents=True)
        for name in adapters:
            (net / name / "wireless").mkdir(parents=True)

        def run(args, **kw):
            assert args[:2] == ["iw", "dev"] and args[3:] == ["link"] and kw["timeout"] <= 10
            answer = adapters[args[2]]
            if isinstance(answer, Exception):
                raise answer
            return mod.subprocess.CompletedProcess(args, answer[0], answer[1], "")
        monkeypatch.setattr(mod, "Path", lambda p: net if p == "/sys/class/net" else Path(p))
        monkeypatch.setattr(mod.subprocess, "run", run)
        return REAL_WIFI_LINKS()
    return machine


CONNECTED = (0, "Connected to 02:00:00:00:00:06 (on wlan0)\n\tSSID: LabNet\n\tfreq: 2437\n")
IDLE = (0, "Not connected.\n")
HANGS = mod.subprocess.TimeoutExpired("iw", 5)


@pytest.mark.parametrize("adapters,links", [
    ({}, []),                                                  # no Wi-Fi hardware: a fact
    ({"wlan0": IDLE, "wlan1": IDLE}, []), ({"wlan0": (161, "Not connected.\n")}, []),
    ({"wlan0": CONNECTED, "wlan1": IDLE}, [LAB_AP]),
    ({"wlan0": HANGS, "wlan1": CONNECTED}, [LAB_AP]),          # what is known is used
    ({"wlan0": FileNotFoundError("iw")}, None), ({"wlan0": IDLE, "wlan1": HANGS}, None),
    ({"wlan0": (237, "")}, None)])                             # refused: nobody can tell
def test_not_connected_and_not_known_are_told_apart(iw, adapters, links):
    assert iw(**adapters) == links


@pytest.mark.parametrize("own_networks", ["", "02:00:00:00:01:01,LabNet"])
def test_an_unreadable_connection_is_not_reported_as_none(tmp_path, serial, monkeypatch,
                                                          own_networks):
    monkeypatch.setattr(mod, "_wifi_links", lambda: None)
    ctx = make_ctx(tmp_path, wifi_own_networks=own_networks)
    serial([det(severity="critical")])
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert "lab_match:unknown" in f.tags and f.severity == "medium"
    assert "could not be read" in f.detail and "not on Wi-Fi" not in f.detail
    assert any("could not be read" in n for n in rf(ctx)["notes"])


def test_network_name_cannot_forge_the_address_the_rules_read(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    fake = "mac=02:00:00:00:00:06"
    serial([det(type="evil_twin", mac="", ssid=fake, evidence=f"SSID {fake} seen twice")])
    EspSensor().run(ctx)
    f = detections(ctx)[0]
    assert re.search(r"mac=([0-9A-Fa-f:]{17})", f.evidence) is None


# --------------------------------------------------------------------------- #
# the nRF24 radios
# --------------------------------------------------------------------------- #
STANDBY = {"status": [fixture("status_result")]}


def answers(scan=None, search=None, more_scans=(), **more):
    return {**STANDBY, "scan": [scan or fixture("scan_result"), *more_scans],
            "search": [search or fixture("search_result")],
            "diag": [fixture("diag_result")], **more}


def test_only_passive_commands_reach_the_port(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([HB], replies=answers())
    EspSensor().run(ctx)
    assert port.written == [b"status\n", b"scan 50\n", b"search 20\n", b"diag\n"]
    assert rf(ctx)["sweep"] == "done"


@pytest.mark.parametrize("scan,search,sent", [
    (0, 5, [b"status\n", b"search 5\n", b"diag\n"]),
    (9999, 0, [b"status\n", b"scan 200\n", b"diag\n"]),        # clamped to the console's limit
    (0, 0, []), (-5, "x", [b"status\n", b"search 20\n", b"diag\n"])])
def test_sweep_counts(tmp_path, serial, scan, search, sent):
    ctx = make_ctx(tmp_path, esp_scan_sweeps=scan, esp_search_sweeps=search)
    port = serial([HB], replies=answers())
    EspSensor().run(ctx)
    assert port.written == sent


def test_sweep_can_be_switched_off(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    port = serial([HB], replies=answers())
    EspSensor().run(ctx)
    assert port.written == [] and rf(ctx)["sweep"] == "off" and rf(ctx)["band"] == "not measured"


@pytest.mark.parametrize("state", ["running", "RUNNING", "scanning", "", None, 5])
def test_radios_in_use_are_left_alone(tmp_path, serial, state):
    ctx = make_ctx(tmp_path)
    port = serial([HB], replies={**answers(), "status": [
        {**fixture("status_result_running"), "state": state}]})
    EspSensor().run(ctx)
    assert port.written == [b"status\n"]
    assert rf(ctx)["sweep"] == "skipped" and "left alone" in rf(ctx)["sweep_reason"]


def test_sweeps_made_while_the_radios_transmit_do_not_count(tmp_path, serial):
    """Somebody presses Start on the control page and scans: that is our own signal."""
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    loud = sweep(50, {m: 50 for m in range(2400, 2480)})
    serial([loud, fixture("ctrl_result_start"), loud, fixture("ctrl_result_stop"),
            sweep(30, {2412: 3}), BOOT, loud])
    EspSensor().run(ctx)
    assert rf(ctx)["sweep_passes"] == 30 and rf(ctx)["sweeps_ignored"] == 3
    assert not of_type(ctx, "rf_wideband_activity")
    assert any("ignored" in n for n in rf(ctx)["notes"])


def test_occupancy_summary(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([HB], replies=answers(scan=sweep(50, {2437: 30, 2402: 5}, {2437: 10}),
                                 search=sweep(20, {2437: 5}, {}, kind="search_result")))
    EspSensor().run(ctx)
    r = rf(ctx)
    assert (r["sweep_passes"], r["swept_channels"], r["active_channels"]) == (70, 80, 2)
    assert r["busiest_channels"][0] == {"channel": 37, "mhz": 2437, "hits": 45,
                                        "busy_pct": 50.0, "nearby": "Wi-Fi 4-8"}
    assert r["busiest_channels"][1]["nearby"] == "Wi-Fi 1, BLE advertising 37"
    assert {w["wifi_channel"] for w in r["wifi_channels"]} == {1, 6, 11}
    assert "lab_wifi" not in r and r["band"] == "quiet"
    f = of_type(ctx, "rf_occupancy")[0]
    assert f.severity == "info" and f.target == "esp:/dev/fake" and "2437 MHz 50%" in f.detail
    spectrum = _esp_asset(ctx).extra["rf"]["spectrum"]
    assert spectrum == [{"mhz": 2402, "busy_pct": 7.1, "hits": 5},
                        {"mhz": 2437, "busy_pct": 50.0, "hits": 45}]


def test_a_quiet_band_is_reported_as_measured(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([HB], replies=answers(scan=sweep(50), search=sweep(20, kind="search_result")))
    EspSensor().run(ctx)
    assert rf(ctx)["band"] == "quiet" and rf(ctx)["busiest_channels"] == []
    assert "0 of 80 channels" in of_type(ctx, "rf_occupancy")[0].detail


def test_few_passes_are_listed_not_judged(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_scan_sweeps=1, esp_search_sweeps=0)
    serial([HB], replies=answers(scan=sweep(1, {m: 1 for m in range(2400, 2480)})))
    EspSensor().run(ctx)
    assert rf(ctx)["band"] == "too few passes to judge"
    assert {f.type for f in ctx.store.findings()} == {"rf_occupancy"}


def one_sweep(tmp_path, serial, hits, **over):
    """A run with a single sweep of 100 passes, so that hits are per cent."""
    ctx = make_ctx(tmp_path, esp_scan_sweeps=100, esp_search_sweeps=0)
    serial([HB], replies=answers(scan=sweep(100, hits, **over)))
    EspSensor().run(ctx)
    return ctx


def everywhere(pct, first=2400, channels=80):
    return {m: pct for m in range(first, first + channels)}


@pytest.mark.parametrize("pct,band", [
    (0, "quiet"), (1, "quiet"), (2, "light use"), (14, "light use"), (15, "busy"), (39, "busy"),
    (40, "crowded"), (69, "crowded")])
def test_names_for_the_band(tmp_path, serial, pct, band):
    ctx = one_sweep(tmp_path, serial, everywhere(pct))
    assert (rf(ctx)["band"], rf(ctx)["band_busy_pct"]) == (band, pct)
    assert {f.type for f in ctx.store.findings()} == {"rf_occupancy"}


@pytest.mark.parametrize("passes,judged", [(19, False), (20, True)])
def test_the_band_is_judged_from_twenty_passes_on(tmp_path, serial, passes, judged):
    ctx = make_ctx(tmp_path, esp_scan_sweeps=passes, esp_search_sweeps=0)
    serial([HB], replies=answers(scan=sweep(passes, everywhere(passes))))
    EspSensor().run(ctx)
    assert (rf(ctx)["sweep_passes"], rf(ctx)["band_busy_pct"]) == (passes, 100)
    assert rf(ctx)["band"] == ("crowded" if judged else "too few passes to judge")
    assert len(of_type(ctx, "rf_wideband_activity")) == judged


@pytest.mark.parametrize("channels,pct,found", [
    (48, 70, True), (47, 70, False), (48, 69, False), (80, 95, True)])     # 48 = 60% of 80
def test_wideband_activity(tmp_path, serial, channels, pct, found):
    ctx = one_sweep(tmp_path, serial, everywhere(pct, channels=channels))
    f = of_type(ctx, "rf_wideband_activity")
    assert len(f) == found and not of_type(ctx, "rf_persistent_emitter")
    if found:
        assert f[0].severity == "medium" and "crowded place" in f[0].detail
        assert f"{channels} of 80 channels" in f[0].detail


def _a_day_of(ctx, frames_a_second: float) -> None:
    """The diary of an ordinary day before this scan."""
    now = mod._now()
    book = files.Log(files.folder(ctx.config) / "diary.jsonl", 10**6)
    for i in range(1, 100):
        book.add({"at": now - now % 600 - i * 600, "heard_s": 600, "own_s": 600, "ch": 6,
                  "frames": round(600 * frames_a_second)})


@pytest.mark.parametrize("usual, heard, radio, doubted", [
    (50, 60, True, True),         # the Wi-Fi goes on as always: it is at the box itself
    (5000, 60, True, False),      # the Wi-Fi has nearly stopped: that is a disturbance
    (50, 50, True, False),        # with gaps the counter gives no rate
    (None, 60, True, False), (50, 60, False, False)])
def test_a_band_that_is_busy_while_the_wifi_goes_on_is_not_believed(
        tmp_path, clock, usual, heard, radio, doubted):
    ctx = make_ctx(tmp_path, radio_enabled=radio)
    if usual:
        _a_day_of(ctx, usual)
    full = everywhere(40)
    ctx.store.set("rf.sweeps", [sweep(40, full, full)])
    said = mod._not_believed(ctx, {"wifi_frames_seen": 6000, "heard_seconds": heard,
                                   "window_seconds": 60})
    assert ("the Wi-Fi works as always" in said) is doubted and bool(said) is doubted


def test_what_is_not_believed_is_a_note_and_no_finding(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_not_believed", lambda ctx, rf: "It is at the box.")
    ctx = one_sweep(tmp_path, serial, everywhere(100))
    assert {f.type for f in ctx.store.findings()} == {"rf_occupancy"}
    assert "It is at the box." in rf(ctx)["notes"] and "band_doubt" not in rf(ctx)


def test_one_busy_wifi_network_is_not_wideband_nor_narrow(tmp_path, serial):
    ctx = one_sweep(tmp_path, serial, everywhere(98, 2427, 21))
    assert {f.type for f in ctx.store.findings()} == {"rf_occupancy"}


@pytest.mark.parametrize("pct,around,found", [
    (90, 0, True), (89, 0, False), (90, 29, True), (90, 30, False)])
def test_persistent_narrow_emitter(tmp_path, serial, pct, around, found):
    ctx = one_sweep(tmp_path, serial, {**everywhere(around, 2445, 20), 2455: pct, 2456: pct})
    f = of_type(ctx, "rf_persistent_emitter")
    assert len(f) == found
    if found:
        assert f[0].severity == "low" and "on 2455 MHz, 2456 MHz," in f[0].detail


@pytest.mark.parametrize("lab_hits,other_hits,found", [
    (60, 10, True), (60, 45, False), (30, 10, True), (29, 0, False), (30, 11, False)])
def test_busy_lab_channel(tmp_path, serial, monkeypatch, lab_hits, other_hits, found):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = one_sweep(tmp_path, serial, {**everywhere(lab_hits, 2427, 21), **{
        m: other_hits for m in [*range(2402, 2423), *range(2452, 2473)]}})
    r = rf(ctx)
    assert r["lab_wifi"] == {"channel": 6, "busy_pct": float(lab_hits), "network": "LabNet"}
    assert [w["lab"] for w in r["wifi_channels"]] == [False, True, False]
    f = of_type(ctx, "rf_lab_channel_busy")
    assert bool(f) is found
    if found:
        assert f[0].severity == "low" and {"channel:6", "lab_correlated"} <= set(f[0].tags)


ADVERTISING = {2402: 95, 2426: 95, 2480: 95}


def test_a_sweep_of_a_few_channels_is_no_picture_of_the_band(tmp_path, serial, monkeypatch):
    """The sensor was left in a mode that listens to three channels only."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = one_sweep(tmp_path, serial, ADVERTISING, channels=3, mode="b")
    r = rf(ctx)
    assert r["band"] == "not measured" and r["sweep_passes"] == 0
    assert not {"band_busy_pct", "wifi_channels", "lab_wifi", "swept_channels"} & set(r)
    assert r["sweep"] == "partial" and "'b'" in r["sweep_reason"]
    (f,) = ctx.store.findings()                                # no "steady signal" at 2402 MHz
    assert (f.type, f.severity) == ("rf_occupancy", "info")
    assert "3 channels" in f.detail and "says nothing about the rest" in f.detail
    assert _esp_asset(ctx).extra["rf"] == {"spectrum": [], "passes": 0, "band": "not measured"}


def test_sweeps_of_another_mode_change_no_figure(tmp_path, serial, monkeypatch):
    """Somebody scans in another mode from the control page while the run is on."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    busy_channel = everywhere(100, 2427, 21)
    alone = rf(one_sweep(tmp_path, serial, busy_channel))
    ctx = make_ctx(tmp_path, esp_scan_sweeps=100, esp_search_sweeps=0)
    serial([HB, fixture("status_result"), {**sweep(200, ADVERTISING, channels=3, mode="b"),
                                           "mode_name": "ble advertising"}],
           replies=answers(scan=sweep(100, busy_channel)))
    EspSensor().run(ctx)
    r = rf(ctx)
    for key in ("sweep", "sweep_passes", "band", "band_busy_pct", "wifi_channels", "lab_wifi",
                "busiest_channels", "swept_channels", "active_channels"):
        assert r[key] == alone[key], key
    assert r["other_sweeps"] == [{"mode": "ble advertising", "channels": 3, "passes": 200}]
    assert any("another mode" in n for n in r["notes"])
    assert "other_sweeps" not in alone and alone["sweep_mode"] == "r"
    assert of_type(ctx, "rf_lab_channel_busy")


def test_a_full_spectrum_sweep_is_averaged_over_the_band_only(tmp_path, serial):
    """126 channels go up to 2525 MHz; nobody may transmit up there, so it is always quiet."""
    ctx = one_sweep(tmp_path, serial, {**everywhere(50, 2400, 84), 2500: 100}, channels=126,
                    mode="f")
    r = rf(ctx)
    assert (r["swept_channels"], r["active_channels"], r["band_busy_pct"]) == (84, 84, 50.0)
    assert r["sweep"] == "done" and 2500 not in [b["mhz"] for b in r["busiest_channels"]]
    assert not of_type(ctx, "rf_persistent_emitter")


def test_dead_radios(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    serial([HB], replies=answers(scan=sweep(50, None, None),
                                 search=sweep(20, None, None, kind="search_result")))
    EspSensor().run(ctx)
    assert rf(ctx)["band"] == "not measured" and not of_type(ctx, "rf_occupancy")
    f = of_type(ctx, "esp_radio_fault")
    assert len(f) == 1 and f[0].severity == "low" and "2 of 2 radios" in f[0].detail
    assert [r["ok"] for r in rf(ctx)["radios"]] == [False, False]


def test_uninitialised_radios_in_standby_are_not_a_fault(tmp_path, serial):
    """That is how status and diag describe healthy radios that nobody uses."""
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([HB, fixture("status_result"), fixture("diag_result")])
    EspSensor().run(ctx)
    assert ctx.store.findings() == []
    assert [r["state"] for r in rf(ctx)["radios"]] == ["uninit", "uninit"]


def test_selftest_and_running_status_do_show_faults(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    bad = copy.deepcopy(fixture("selftest_result"))
    bad["modules"][1].update(ok=False, status="no chip")
    serial([HB, bad])
    EspSensor().run(ctx)
    assert "module-2 (no chip)" in of_type(ctx, "esp_radio_fault")[0].detail

    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    down = copy.deepcopy(fixture("status_result_running"))
    down["modules"][0]["bus"] = "down"
    serial([HB, down])
    EspSensor().run(ctx)
    assert "1 of 2 radios" in of_type(ctx, "esp_radio_fault")[0].detail


def test_unanswered_sweep_is_partial(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([HB], replies={**STANDBY, "scan": [
        {"t": "cmd_error", "cmd": "scan", "msg": "radio busy"}],
        "search": [sweep(20, {2412: 4}, kind="search_result")]})
    EspSensor().run(ctx)
    assert rf(ctx)["sweep"] == "partial" and "radio busy" in rf(ctx)["sweep_reason"]
    assert rf(ctx)["sweep_passes"] == 20 and port.closed


def test_sweep_cut_off_before_any_answer_is_failed_not_partial(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([HB], replies=STANDBY)
    ctx.should_stop = lambda: len(port.written) >= 2           # stopped during the first scan
    EspSensor().run(ctx)
    assert port.written == [b"status\n", b"scan 50\n"]         # nothing after the stop
    assert rf(ctx)["sweep"] == "failed" and "stopped" in rf(ctx)["sweep_reason"]


@pytest.mark.parametrize("own,outcome,passes", [
    ([sweep(50, {2437: 10})], "done", 52), ([], "partial", 2)])
def test_somebody_elses_sweep_is_not_taken_for_the_runs_own(tmp_path, serial, own, outcome,
                                                            passes):
    """The control page's 'Scan 2' is still unanswered when the run asks for 50 passes."""
    ctx = make_ctx(tmp_path, esp_search_sweeps=0)
    serial([HB], replies=answers(scan=sweep(2, {2437: 1}), more_scans=own))
    EspSensor().run(ctx)
    r = rf(ctx)
    assert (r["sweep"], r["sweep_passes"]) == (outcome, passes)
    assert ("only 2 of 50 passes" in r["sweep_reason"]) == (outcome == "partial")


def test_the_serial_session_sends_passive_commands_only(clock):
    port = FakePort(clock, [HB], replies=answers())
    session = mod._SerialSession(port, lambda line: None)
    for command in ("start", "stop", "power 3", "ch 6", "help", "scan 0", "scan 201", "scan 5 5",
                    "status;start", "scan 5\nstart", "", None):
        reply = session.ask(command)
        assert (reply.ok, reply.status) == (False, "refused"), command
    assert port.written == [] and port.reads == 0


def test_commands_wait_until_a_restarting_sensor_is_ready(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([BOOT], replies=answers())
    EspSensor().run(ctx)
    assert port.written == []                                  # it booted and then hung
    assert rf(ctx)["sweep"] == "failed"
    ctx = make_ctx(tmp_path)
    port = serial([BOOT, fixture("info")], replies=answers())
    EspSensor().run(ctx)
    assert port.written[0] == b"status\n" and rf(ctx)["sweep"] == "done"


def test_silent_console_costs_no_sweep_time(tmp_path, serial, clock):
    ctx = make_ctx(tmp_path)
    serial([HB])                                              # heartbeats, but no answers
    begun = clock.mono
    EspSensor().run(ctx)
    assert rf(ctx)["sweep"] == "failed" and "did not answer" in rf(ctx)["sweep_reason"]
    assert 30 <= clock.mono - begun < 32                      # inside the listening time


def test_every_fixture_is_accepted(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    frames = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(FIX.glob("*.json"))]
    assert len(frames) >= 16
    serial(frames)
    EspSensor().run(ctx)
    assert _esp_asset(ctx).extra["malformed_lines"] == 0
    assert not of_type(ctx, "module_error") and len(detections(ctx)) == 1


@pytest.mark.parametrize("name", ["scan_result", "search_result", "status_result",
                                  "diag_result", "selftest_result", "heartbeat", "info"])
def test_mangled_frames_never_crash(tmp_path, serial, name):
    """Every field of every frame replaced by every wrong type, one at a time."""
    base = fixture(name)
    frames = [fixture("status_result")]
    for key in base:
        if key != "t":
            frames += [{**base, key: bad} for bad in (None, "x", -1, 1e300, True, [], [None],
                                                      {}, [{"id": "a", "hits": {"x": 1}}])]
    for m_key in ("id", "ok", "hits", "name", "status", "state", "bus"):
        for bad in (None, "x", -1, [], {}, [1], [{"freq": None}], [{"freq": 1e99, "hits": []}]):
            frames.append({**base, "modules": [{**(base.get("modules") or [{}])[0], m_key: bad}]})
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial(frames)
    EspSensor().run(ctx)
    assert not of_type(ctx, "module_error")
    rf(ctx)


# --------------------------------------------------------------------------- #
# coverage: what the run could not see
# --------------------------------------------------------------------------- #
def test_silent_sensor_is_an_error_not_a_quiet_network(tmp_path, serial):
    ctx = make_ctx(tmp_path)
    port = serial([])
    EspSensor().run(ctx)
    f = of_type(ctx, "module_error")
    assert len(f) == 1 and "says nothing about" in f[0].detail
    assert port.written == [] and _esp_asset(ctx).alive is False
    assert rf(ctx)["heard_seconds"] == 0


def test_unplugged_midway_keeps_what_was_heard(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([HB, DET_SRC], fail_after=2)
    EspSensor().run(ctx)
    assert len(detections(ctx)) == 1
    assert "device disconnected" in of_type(ctx, "module_error")[0].detail


def test_line_split_by_read_timeouts_is_joined(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    port = serial([])
    whole = json.dumps(det()).encode() + b"\n"
    port.queue = [whole[:40], whole[40:90], whole[90:], HB.encode() + b"\n"]
    EspSensor().run(ctx)
    assert len(detections(ctx)) == 1 and _esp_asset(ctx).extra["malformed_lines"] == 0


def test_single_channel_and_restart_are_noted(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [{**LAB_AP, "mhz": 2462}])
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([HB, HB_LATE, fixture("boot"), fixture("heartbeat")])   # uptime 55000 -> 20003
    EspSensor().run(ctx)
    r = rf(ctx)
    assert r["wifi_channels_heard"] == [6] and r["sensor_restarts"] == 1
    assert r["wifi_frames_seen"] == (1500 - 1234) + 859
    assert any("channel 6 only" in n for n in r["notes"])
    assert any("not the lab network's" in n for n in r["notes"])


def test_the_labs_other_channels_are_named(tmp_path, serial, monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:07", "LabNet", 11)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:04", "LabNet", 1)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:66", "LabNet", 13)  # not known to be the lab's
    serial([HB])                                               # the detector sits on 6
    EspSensor().run(ctx)
    assert any("also uses channel 1, 11," in n for n in rf(ctx)["notes"])
    assert not any("not the lab network's" in n for n in rf(ctx)["notes"])


def test_run_can_be_stopped(tmp_path, serial, clock):
    ctx = make_ctx(tmp_path, esp_listen_seconds=600)
    begun = clock.mono
    ctx.should_stop = lambda: clock.mono - begun > 20
    serial([HB, DET_SRC])
    EspSensor().run(ctx)
    assert clock.mono - begun < 25 and len(detections(ctx)) == 1


# --------------------------------------------------------------------------- #
# frames the firmware does not send yet (deploy/ESP-FIRMWARE-REQUESTS.md)
# --------------------------------------------------------------------------- #
def test_requested_firmware_frames(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    ctx.store.add_asset("02:00:00:00:00:0A", kind="wifi_ap", mac="02:00:00:00:00:0A",
                        ssid="Known", signal="-30")
    roster = {"t": "wifi_roster", "channel": 6, "stations": [
        {"mac": "02:00:00:00:00:0a", "ap": True, "ssid": "Known", "rssi": -80, "channel": 6},
        {"mac": "02:00:00:00:00:0B", "ap": True, "ssid": "New", "rssi": -71, "channel": 11},
        {"mac": "02:00:00:00:00:0C", "ap": False, "bssid": "02:00:00:00:00:0B", "rssi": -60,
         "channel": 11},
        {"mac": "bad"}, None, 7, {"mac": "02:00:00:00:00:0D", "rssi": "x", "channel": 999}]}
    ctx.store.add_asset("10.0.0.9", mac="02:00:00:00:00:0C", alive=True)
    hopping = {**json.loads(HB), "hop": True, "channels": [1, 6, 11, "x", 0, None]}
    serial([hopping, roster, roster, det(rssi=-71), det(rssi=-64)])
    EspSensor().run(ctx)
    r = rf(ctx)
    assert r["wifi_channels_heard"] == [1, 6, 11] and r["wifi_channel_hopping"] is True
    assert not any("only" in n for n in r["notes"])
    assert [s["mac"][-2:] for s in r["stations"]] == ["0C", "0B", "0A"]          # by signal
    assert r["other_devices"] == 1                             # 0D: nobody knows it
    assets = {a.ip: a for a in ctx.store.assets()}
    assert assets["02:00:00:00:00:0A"].signal == "-30"         # the Wi-Fi scan's record stands
    assert assets["02:00:00:00:00:0B"].kind == "wifi_ap"
    assert not {"02:00:00:00:00:0C", "02:00:00:00:00:0D"} & set(assets)
    assert assets["10.0.0.9"].extra["wifi"] == {
        "role": "client", "ap": "02:00:00:00:00:0B", "channel": "11", "signal": "-60",
        "seen_by": "esp"}
    assert "rssi=-64" in detections(ctx)[0].evidence


def test_a_device_at_the_labs_access_point_is_not_counted_with_the_others(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    ctx.store.add_asset("10.0.0.1", mac=ROUTER, alive=True)
    serial([{"t": "wifi_roster", "stations": [
        {"mac": ROUTER, "ap": True, "ssid": "LabNet", "channel": 6},
        {"mac": "02:00:00:00:00:0C", "bssid": ROUTER, "rssi": -60},
        {"mac": "02:00:00:00:00:0D", "bssid": "02:AA:00:00:00:99", "rssi": -70}]}])
    EspSensor().run(ctx)
    assert rf(ctx)["other_devices"] == 1


def test_the_board_adds_its_strength_to_what_another_ear_noted(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    noted = {"role": "client", "ap": ROUTER, "signal": "-50", "seen_by": "airodump-ng"}
    ctx.store.add_asset("10.0.0.9", mac="02:00:00:00:00:0C", alive=True, extra={"wifi": noted})
    serial([{"t": "wifi_roster", "stations": [{"mac": "02:00:00:00:00:0C", "rssi": -60}]}])
    EspSensor().run(ctx)
    host = next(a for a in ctx.store.assets() if a.ip == "10.0.0.9")
    assert host.extra["wifi"] == {**noted, "heard": {"airodump-ng": -50, "esp": -60}}


def test_an_access_point_in_the_roster_can_be_the_labs(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    ctx.store.add_asset("10.0.0.1", mac=ROUTER, alive=True)
    serial([{"t": "wifi_roster", "stations": [{"mac": "02:00:00:00:00:06", "ap": True,
                                               "ssid": "LabNet", "channel": 6}]},
            det(type="evil_twin", mac="02:00:00:00:00:66", ssid="LabNet")])
    EspSensor().run(ctx)
    assert "lab_match:ssid" in detections(ctx)[0].tags


def test_the_request_document_matches_the_parser(tmp_path, serial):
    """Every example line promised to the firmware's maintainer is understood here, and
    nothing in it became a command that a scan sends by itself."""
    doc = (ROOT / "deploy" / "ESP-FIRMWARE-REQUESTS.md").read_text(encoding="utf-8")
    lines = [ln for block in re.findall(r"```json\n(.*?)```", doc, re.S)
             for ln in block.strip().splitlines()]
    assert {json.loads(ln)["t"] for ln in lines} == {
        "config_result", "cmd_error", "heartbeat", "wifi_roster", "detection", "scan_result"}
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial(lines)
    EspSensor().run(ctx)
    assert _esp_asset(ctx).extra["malformed_lines"] == 0
    r = rf(ctx)
    assert r["wifi_channels_heard"] == [1, 6, 11]
    assert len(r["stations"]) == r["other_devices"] == 1
    assert "rssi=-64" in detections(ctx)[0].evidence
    (sweep,) = [json.loads(ln) for ln in lines if '"scan_result"' in ln]
    occ = esp_link.occupancy([sweep])
    assert list(occ.span()) == [2402, 2426, 2480] and occ.busy_pct(2426) == 35.0
    for command in ("wifich auto", "wifich 6"):
        assert command in doc and len(command) <= esp_link.MAX_COMMAND_CHARS
        with pytest.raises(esp_link.CommandRejected):
            esp_link.validate_command(command)


def test_roster_is_bounded(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([{"t": "wifi_roster", "stations": [
        {"mac": f"02:00:00:00:{n >> 8:02X}:{n & 255:02X}", "rssi": -50} for n in range(2000)]}])
    EspSensor().run(ctx)
    assert not [a for a in ctx.store.assets() if a.kind == "wifi_client"]
    assert rf(ctx)["other_devices"] == mod.MAX_STATIONS and rf(ctx)["stations"] == []


def test_the_list_of_access_points_is_bounded(tmp_path, serial):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([{"t": "wifi_roster", "stations": [
        {"mac": f"02:00:00:00:00:{n:02X}", "rssi": -50, "ap": True} for n in range(90)]}])
    EspSensor().run(ctx)
    assert len(rf(ctx)["stations"]) == 50 and "other_devices" not in rf(ctx)


# --------------------------------------------------------------------------- #
# a busy port
# --------------------------------------------------------------------------- #
def busy_port(monkeypatch):
    @contextmanager
    def opened(name, baud, read_timeout=0.5):
        raise mod.PortBusy("could not open /dev/fake: [Errno 11] busy")
        yield
    monkeypatch.setattr(mod, "_open_serial", opened)


def test_busy_serial_port_handled_gracefully(tmp_path, monkeypatch):
    ctx = make_ctx(tmp_path)
    busy_port(monkeypatch)
    EspSensor().run(ctx)                          # must NOT raise or hang
    busyf = of_type(ctx, "esp_sensor_busy")
    assert len(busyf) == 1 and "busy" in busyf[0].title.lower()
    assert detections(ctx) == [] and not of_type(ctx, "module_error")
    assert _esp_asset(ctx).extra["busy"] is True
    assert _esp_asset(ctx).alive is False
    assert rf(ctx)["sweep"] == "unavailable" and "busy" in rf(ctx)["sweep_reason"]


# --------------------------------------------------------------------------- #
# HTTP transport
# --------------------------------------------------------------------------- #
def test_http_transport_ingests_status_and_detections(tmp_path, monkeypatch):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local", esp_listen_seconds=0)
    status = {"uptime_ms": 5, "mode": "connected", "channel": 6, "frames_seen": 10,
              "dropped": 0, "wifi_connected": True, "detections_total": 1}
    detobj = json.loads(DET_TWIN)

    def fake_get(base, path, timeout):
        assert base == "http://esp.local"
        if path == "/status":
            return status
        if path == "/detections":
            return {"count": 1, "detections": [detobj]}
        return None

    monkeypatch.setattr(mod, "_http_get_json", fake_get)
    EspSensor().run(ctx)
    assert len(of_type(ctx, "evil_twin")) == 1
    esp = _esp_asset(ctx)
    assert esp.ip == "esp:http://esp.local"
    assert esp.extra["transport"] == "http"
    assert esp.extra["mode"] == "connected"
    assert esp.alive is True
    r = rf(ctx)
    assert r["sweep"] == "unavailable" and "HTTP" in r["sweep_reason"]
    assert r["heard_seconds"] is None and r["wifi_channels_heard"] == [6]


def http_sensor(monkeypatch, clock, every=2.5):
    """An endpoint with a new detection every few seconds that repeats the older ones.
    Returns the list of requests."""
    begun, asked = clock.wall, []

    def get(base, path, timeout):
        asked.append(path)
        if path == "/status":
            return {"mode": "connected", "channel": 6}
        return {"detections": [det(uptime_ms=n) for n in range(int((clock.wall - begun)
                                                                   // every) + 1)]}
    monkeypatch.setattr(mod, "_http_get_json", get)
    return asked


def test_http_detections_carry_the_time_they_were_polled(tmp_path, clock, monkeypatch):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local", esp_listen_seconds=10)
    asked, begun = http_sensor(monkeypatch, clock), clock.wall
    EspSensor().run(ctx)
    row, = rf(ctx)["detections"]
    assert row["count"] == 5                                   # repeats are not counted again,
    assert row["first_seen"] == esp_link.iso_utc(begun)        # and the last poll comes at the
    assert row["last_seen"] == esp_link.iso_utc(begun + 10)    # very end
    assert asked == ["/status", "/detections"] * 5 and clock.wall == begun + 10


@pytest.mark.parametrize("after", [0, 5])
def test_http_polling_stops_when_the_run_is_stopped(tmp_path, clock, monkeypatch, after):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local", esp_listen_seconds=120)
    http_sensor(monkeypatch, clock)
    begun = clock.wall
    ctx.should_stop = lambda: clock.wall - begun >= after
    EspSensor().run(ctx)
    assert clock.wall - begun <= after + 0.5
    assert rf(ctx)["detections"][0]["count"] == (1 if after == 0 else 2)


def test_http_endpoint_that_dies_is_an_error(tmp_path, monkeypatch):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local", esp_listen_seconds=0)

    def refuse(*a):
        raise OSError("connection refused")
    monkeypatch.setattr(mod, "_http_get_json", refuse)
    EspSensor().run(ctx)
    assert len(of_type(ctx, "module_error")) == 1 and _esp_asset(ctx).alive is False


# --------------------------------------------------------------------------- #
# through the dashboard's bridge
# --------------------------------------------------------------------------- #
class Bridge:
    """The dashboard's side: a real LinkPublisher in front of a scripted ESP."""

    def __init__(self, ctx, clock, monkeypatch, replies=None):
        self.clock, self.sent, self.outbox = clock, [], []
        self.replies = answers() if replies is None else replies
        self.pub = esp_link.LinkPublisher(ctx.config, "/dev/fake", self.send,
                                          clock=clock.time, mono=clock.monotonic)
        real = esp_link.request_command
        monkeypatch.setattr(esp_link, "request_command", lambda cfg, cmd, **kw: real(
            cfg, cmd, **{**kw, "sleep": self.turn, "mono": clock.monotonic,
                         "clock": clock.time}))
        monkeypatch.setattr(mod, "_sleep", self.turn)
        state = esp_link.link_state
        monkeypatch.setattr(esp_link, "link_state", lambda cfg, port="", now=None: state(
            cfg, port, now=clock.wall if now is None else now))

        def no_port(*a, **k):
            raise AssertionError("the plugin opened the port the bridge holds")
        monkeypatch.setattr(mod, "_open_serial", no_port)

    def send(self, text):
        self.sent.append(text)
        self.outbox += [as_asked(f, text) for f in self.replies.get(text.split()[0], [])]
        return True

    def hear(self, *frames, gap=1.0):
        for f in frames:
            self.pub.frame(json.loads(f) if isinstance(f, str) else f)
            self.clock.advance(gap)
            self.pub.tick()

    def turn(self, seconds):
        self.clock.advance(max(seconds, 0.3))
        frames, self.outbox = self.outbox, []
        self.hear(*frames, gap=0)
        self.pub.tick()


@pytest.fixture
def bridge(tmp_path, clock, monkeypatch):
    def make(ctx, **kw):
        b = Bridge(ctx, clock, monkeypatch, **kw)
        b.pub.connected()
        b.hear(HB, gap=1.2)
        return b
    return make


def begin(ctx, clock):
    ctx.store.run.started_at = esp_link.iso_utc(clock.wall)


def test_bridge_run_covers_the_whole_scan(tmp_path, clock, bridge):
    """The scan has been running for an hour when the sensor's turn comes."""
    ctx = make_ctx(tmp_path)
    b = bridge(ctx)
    b.hear(det(mac="02:00:00:00:00:01"), gap=10)               # before the run
    begin(ctx, clock)
    clock.advance(1)
    b.hear(det(mac="02:00:00:00:00:02"), gap=0)
    for _ in range(360):
        b.hear(HB, gap=10)
    b.hear(det(mac="02:00:00:00:00:03"), HB)
    assert EspSensor().is_available(ctx) == (True, "")
    begun = clock.mono
    EspSensor().run(ctx)
    assert clock.mono - begun < 10                             # an hour is on record: no wait
    assert {f.target for f in detections(ctx)} == {"02:00:00:00:00:02", "02:00:00:00:00:03"}
    r = rf(ctx)
    assert r["transport"] == "bridge" and r["window_seconds"] >= 3600
    assert r["window_seconds"] - r["heard_seconds"] <= 1
    assert r["sweep"] == "done" and r["sweep_passes"] == 50 + 20
    assert b.sent == ["status", "scan 50", "search 20", "diag"]
    esp = _esp_asset(ctx)
    assert esp.ip == "esp:/dev/fake" and esp.kind == "esp_sensor" and esp.alive
    assert not of_type(ctx, "esp_sensor_busy") and not of_type(ctx, "module_error")


def test_lookback_reaches_before_the_run(tmp_path, clock, bridge):
    ctx = make_ctx(tmp_path, esp_lookback_seconds=60, esp_active_sweep=False)
    b = bridge(ctx)
    b.hear(det(mac="02:00:00:00:00:01"), gap=100)
    b.hear(det(mac="02:00:00:00:00:02"), gap=30)
    begin(ctx, clock)
    b.hear(HB)
    EspSensor().run(ctx)
    assert {f.target for f in detections(ctx)} == {"02:00:00:00:00:02"}


def test_short_run_waits_for_the_listening_time(tmp_path, clock, bridge):
    ctx = make_ctx(tmp_path, esp_listen_seconds=30)
    b = bridge(ctx)
    begin(ctx, clock)
    begun = clock.mono
    EspSensor().run(ctx)
    assert 28 <= clock.mono - begun <= 33


def test_bridge_silences_are_reported(tmp_path, clock, bridge):
    ctx = make_ctx(tmp_path, esp_active_sweep=False, esp_listen_seconds=0)
    b = bridge(ctx)
    begin(ctx, clock)
    b.hear(HB, gap=5)
    b.hear(HB, gap=300)
    b.hear(HB, HB, gap=1)
    EspSensor().run(ctx)
    r = rf(ctx)
    assert 300 <= r["window_seconds"] - r["heard_seconds"] <= 302
    assert any("silent for 30" in n for n in r["notes"])


def test_running_radios_are_left_alone_through_the_bridge(tmp_path, clock, bridge):
    ctx = make_ctx(tmp_path)
    b = bridge(ctx, replies={**answers(), "status": [fixture("status_result_running")]})
    begin(ctx, clock)
    EspSensor().run(ctx)
    assert b.sent == ["status"] and rf(ctx)["sweep"] == "skipped"


def test_spool_unwritable_still_uses_the_answers(tmp_path, clock, bridge, monkeypatch):
    ctx = make_ctx(tmp_path)
    b = bridge(ctx, replies=answers(scan=sweep(50, {2437: 25})))
    monkeypatch.setattr(b.pub, "_spool", lambda *a: None)
    begin(ctx, clock)
    EspSensor().run(ctx)
    assert rf(ctx)["busiest_channels"][0]["mhz"] == 2437


def test_corrupt_spool_lines_do_not_stop_a_run(tmp_path, clock, bridge):
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    b = bridge(ctx)
    begin(ctx, clock)
    b.hear(DET_SRC)
    with open(esp_link.link_dir(ctx.config) / "frames.jsonl", "ab") as fh:
        fh.write(b"\x00\xffgarbage\n{\n")
    b.hear(DET_TWIN)
    EspSensor().run(ctx)
    assert len(detections(ctx)) == 2 and _esp_asset(ctx).extra["malformed_lines"] == 2


def test_a_flood_cannot_erase_an_attack_nor_pass_for_silence(tmp_path, clock, bridge,
                                                             monkeypatch):
    """An attack at the start of a long run, then thousands of frames that fill the record."""
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    monkeypatch.setattr(esp_link, "SPOOL_MAX_BYTES", 30_000)
    monkeypatch.setattr(esp_link, "DETECTIONS_MAX_BYTES", 30_000)
    ctx = make_ctx(tmp_path, esp_active_sweep=False, esp_listen_seconds=0)
    b = bridge(ctx)
    clock.advance(1)
    begin(ctx, clock)
    b.hear(det(mac=LAB_AP["bssid"], severity="critical"), gap=2)
    flood = 700
    for n in range(flood):
        b.hear(HB, det(mac=f"02:00:00:01:{n >> 8:02X}:{n & 255:02X}", channel=11), gap=2)
    EspSensor().run(ctx)
    r = rf(ctx)
    first = r["detections"][0]
    assert (first["source"], first["severity"], first["count"]) == (LAB_AP["bssid"], "critical", 1)
    assert first["first_seen"] == ctx.store.run.started_at
    # No detection is lost, only their addresses, and nobody claims that the sensor was quiet.
    assert _esp_asset(ctx).extra["heartbeats"] < flood
    window = esp_link.read_frames(ctx.config, 0, clock.wall)
    assert sum(x.count for x in window.records if x.frame["t"] == "detection") == flood + 1
    assert r["overwritten_before"] > ctx.store.run.started_at
    assert any("overwritten" in n and r["overwritten_before"] in n for n in r["notes"])
    assert not any("silent" in n for n in r["notes"])
    assert 0 < r["heard_seconds"] < r["window_seconds"] - 600


def leave(b, how, clock):
    """The sensor or its bridge goes away, one way or another, a while before its turn."""
    if how == "unplugged":
        b.pub.disconnected("device disconnected")
    elif how == "bridge off":
        b.pub.close()
    for _ in range(15):
        clock.advance(4)
        if how in ("unplugged", "sensor hangs"):
            b.pub.tick()


@pytest.mark.parametrize("how,claimed,reason", [
    ("unplugged", False, "not present"), ("bridge off", False, "not present"),
    ("bridge hangs", True, "last published"), ("sensor hangs", True, "silent")])
def test_what_a_vanished_sensor_had_heard_is_reported(tmp_path, clock, bridge, host, monkeypatch,
                                                      how, claimed, reason):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])
    ctx = make_ctx(tmp_path)
    b = bridge(ctx)
    b.hear(det(mac="02:00:00:00:00:01"), gap=2)                # before the run
    begin(ctx, clock)
    for _ in range(3):
        b.hear(det(mac=LAB_AP["bssid"], severity="critical"), HB, gap=5)
    last = esp_link.iso_utc(clock.wall - 5)
    leave(b, how, clock)
    host(present=False, claimed=claimed)
    assert EspSensor().is_available(ctx) == (True, "")
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert f.target == LAB_AP["bssid"] and f.severity == "critical" and "3x " in f.evidence
    (e,) = of_type(ctx, "module_error")
    assert (e.title, e.severity) == ("ESP sensor read ended early", "low")
    assert last in e.detail and reason in e.detail
    r = rf(ctx)
    assert r["transport"] == "bridge" and r["window_start"] == ctx.store.run.started_at
    assert r["sweep"] == "unavailable" and reason in r["sweep_reason"]
    # a bridge that holds the port gets up to ten more seconds
    assert 55 <= r["window_seconds"] - r["heard_seconds"] <= (80 if how == "sensor hangs" else 66)
    assert any("silent for" in n for n in r["notes"])
    assert b.sent == [] and _esp_asset(ctx).alive is False     # nothing was asked of it


@pytest.mark.parametrize("how,claimed", [("unplugged", False), ("bridge hangs", True)])
def test_a_vanished_sensor_with_nothing_of_this_run_is_unavailable(tmp_path, clock, bridge, host,
                                                                   how, claimed):
    ctx = make_ctx(tmp_path)
    b = bridge(ctx)
    b.hear(DET_SRC, gap=2)
    leave(b, how, clock)
    begin(ctx, clock)
    host(present=False, claimed=claimed)
    ok, reason = EspSensor().is_available(ctx)
    assert not ok and ("not present" in reason or "last published" in reason)


def test_the_bridges_record_and_an_own_reading_are_joined(tmp_path, clock, bridge, host, serial):
    """The dashboard was closed during the run, so the module opens the port itself."""
    ctx = make_ctx(tmp_path, esp_listen_seconds=5)
    b = bridge(ctx)
    clock.advance(1)
    begin(ctx, clock)
    b.hear(det(mac="02:00:00:00:00:01"), HB)
    leave(b, "bridge off", clock)
    host(present=True)
    serial([HB, det(mac="02:00:00:00:00:01"), det(mac="02:00:00:00:00:02")], replies=answers())
    EspSensor().run(ctx)
    assert {f.target[-1]: f.evidence.split("x")[0] for f in detections(ctx)} == {"1": "2", "2": "1"}
    r = rf(ctx)
    assert r["transport"] == "serial" and r["sweep"] == "done"
    assert r["window_start"] == ctx.store.run.started_at
    assert "switched off" in r["notes"][0] and r["notes"][0].startswith("Until ")
    assert r["window_seconds"] - r["heard_seconds"] >= 55
    assert _esp_asset(ctx).alive and not of_type(ctx, "module_error")


def test_http_does_not_repeat_what_the_bridge_recorded(tmp_path, clock, bridge, host,
                                                       monkeypatch):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local", esp_listen_seconds=0)
    b = bridge(ctx)
    clock.advance(1)
    begin(ctx, clock)
    b.hear(det(uptime_ms=1), det(uptime_ms=2))
    leave(b, "bridge off", clock)
    recent = [{k: v for k, v in det(uptime_ms=n).items() if k != "t"} for n in (2, 3)]
    monkeypatch.setattr(mod, "_http_get_json", lambda base, path, timeout: (
        {"mode": "connected", "channel": 6} if path == "/status" else {"detections": recent}))
    EspSensor().run(ctx)
    assert rf(ctx)["transport"] == "http" and rf(ctx)["detections"][0]["count"] == 3


@pytest.mark.parametrize("claimed", [True, False])
def test_the_record_survives_a_port_that_somebody_took(tmp_path, clock, bridge, host, monkeypatch,
                                                       claimed):
    ctx = make_ctx(tmp_path)
    b = bridge(ctx)
    clock.advance(1)
    begin(ctx, clock)
    b.hear(DET_SRC, HB)
    leave(b, "bridge off", clock)
    host(present=True)
    busy_port(monkeypatch)
    holder = iter([""] + ["owned" if claimed else ""] * 99)    # free when asked first
    monkeypatch.setattr(mod, "serial_claimed_by_other", lambda p, config=None: next(holder))
    EspSensor().run(ctx)
    assert len(detections(ctx)) == 1 and not of_type(ctx, "skipped")
    assert bool(of_type(ctx, "esp_sensor_busy")) is not claimed
    assert bool(of_type(ctx, "module_error")) is claimed
    assert _esp_asset(ctx).alive is False


def test_a_bridge_that_only_just_heard_the_sensor_is_waited_for(tmp_path, clock, monkeypatch):
    """A frame is on record, but the snapshot of that moment does not say "live" yet."""
    ctx = make_ctx(tmp_path, esp_listen_seconds=0)
    begin(ctx, clock)
    b = Bridge(ctx, clock, monkeypatch)
    b.pub.connected()
    b.hear(HB, DET_SRC, gap=0)
    assert esp_link.link_state(ctx.config, "/dev/fake").status == "silent"
    assert EspSensor().is_available(ctx) == (True, "")
    EspSensor().run(ctx)
    assert rf(ctx)["sweep"] == "done" and len(detections(ctx)) == 1
    assert b.sent == ["status", "scan 50", "search 20", "diag"]
    assert not of_type(ctx, "module_error")


def test_race_with_a_bridge_that_just_opened_the_port(tmp_path, clock, monkeypatch):
    """The port was free when the run asked, and taken when it opened it."""
    ctx = make_ctx(tmp_path, esp_active_sweep=False, esp_listen_seconds=5)
    begin(ctx, clock)
    b = Bridge(ctx, clock, monkeypatch)
    busy_port(monkeypatch)
    turns = []

    def turn(seconds):
        turns.append(1)
        b.turn(seconds)
        if len(turns) == 2:
            b.pub.connected()
        if len(turns) == 8:
            b.hear(HB, DET_SRC)
    monkeypatch.setattr(mod, "_sleep", turn)
    EspSensor().run(ctx)
    assert rf(ctx)["transport"] == "bridge" and len(detections(ctx)) == 1
    assert not of_type(ctx, "esp_sensor_busy")


def test_bridge_that_publishes_nothing_is_a_quiet_skip(tmp_path, clock, monkeypatch):
    ctx = make_ctx(tmp_path)
    b = Bridge(ctx, clock, monkeypatch)
    b.pub.connected()                                          # the port is held, the ESP is mute
    busy_port(monkeypatch)
    EspSensor().run(ctx)
    assert [f.type for f in ctx.store.findings()] == ["skipped"]
    assert "sent nothing yet" in ctx.store.findings()[0].detail and ctx.store.assets() == []


# --------------------------------------------------------------------------- #
# availability
# --------------------------------------------------------------------------- #
@pytest.fixture
def host(monkeypatch):
    """host(present, access, claimed) sets up what the machine looks like."""
    def setup(present=False, access=True, claimed=False, http=None):
        monkeypatch.setattr(mod, "_serial_present", lambda p: present)
        monkeypatch.setattr(mod, "_import_serial", lambda: object())
        monkeypatch.setattr(mod, "_can_access", lambda p: access)
        monkeypatch.setattr(mod, "_in_group", lambda g: False)
        monkeypatch.setattr(mod, "serial_claimed_by_other",
                            lambda p, config=None: "owned" if claimed else "")
        monkeypatch.setattr(mod, "_http_get_json", lambda base, path, timeout: http)
    return setup


def test_is_available_on_serial_presence(tmp_path, host):
    host(present=True)
    assert EspSensor().is_available(make_ctx(tmp_path)) == (True, "")


def test_is_available_dialout_message(tmp_path, host):
    host(present=True, access=False)
    ok, reason = EspSensor().is_available(make_ctx(tmp_path))
    assert not ok and "dialout" in reason


def test_is_available_on_http(tmp_path, host):
    host(http={"mode": "connected"})
    ctx = make_ctx(tmp_path, esp_url="http://esp.local")
    assert EspSensor().is_available(ctx) == (True, "")
    host(present=True, http=None)                              # HTTP was asked for: no fallback
    ok, reason = EspSensor().is_available(ctx)
    assert not ok and "did not respond" in reason


def test_is_available_absent(tmp_path, host):
    host()
    ok, reason = EspSensor().is_available(make_ctx(tmp_path))
    assert not ok and "not present" in reason


def test_availability_follows_the_bridge(tmp_path, clock, bridge, host):
    ctx = make_ctx(tmp_path)
    b = bridge(ctx)
    host(present=False, claimed=True)                          # another process, port held
    assert EspSensor().is_available(ctx) == (True, "")
    host(present=True, claimed=False)                          # a run inside the dashboard
    assert EspSensor().is_available(ctx) == (True, "")

    begin(ctx, clock)                                          # nothing is heard from here on
    for _ in range(12):                                        # the ESP hangs, the bridge lives
        clock.advance(4)
        b.pub.tick()
    ok, reason = EspSensor().is_available(ctx)
    assert not ok and "bridge" in reason and "silent" in reason

    clock.advance(600)                                         # the bridge itself hangs
    host(present=True, claimed=True)
    ok, reason = EspSensor().is_available(ctx)
    assert not ok and "last published" in reason and "min ago" in reason

    host(present=True, claimed=False)                          # it is gone: the port is free
    assert EspSensor().is_available(ctx) == (True, "")


def test_http_is_used_when_the_bridge_is_stale(tmp_path, clock, bridge, host):
    ctx = make_ctx(tmp_path, esp_url="http://esp.local")
    bridge(ctx)
    clock.advance(600)
    begin(ctx, clock)
    host(claimed=True, http={"mode": "connected"})
    assert EspSensor().is_available(ctx) == (True, "")


def test_is_available_never_raises(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(mod.esp_link, "link_state", boom)
    ok, reason = EspSensor().is_available(make_ctx(tmp_path))
    assert not ok and "boom" in reason


def test_is_available_needs_no_run(tmp_path, clock, bridge, host):
    """`sentinel modules` and the dashboard ask before there is a run."""
    from types import SimpleNamespace
    ctx = make_ctx(tmp_path)
    bridge(ctx)
    clock.advance(600)
    host(present=False)
    ok, reason = EspSensor().is_available(SimpleNamespace(config=ctx.config))
    assert not ok and "not present" in reason


def test_run_never_raises(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(mod.esp_link, "link_state", boom)
    ctx = make_ctx(tmp_path)
    EspSensor().run(ctx)
    assert "boom" in of_type(ctx, "module_error")[0].detail


# --------------------------------------------------------------------------- #
# the shipped correlation rules, fed by the real plugin
# --------------------------------------------------------------------------- #
def chains(ctx, extra_findings=()):
    from core.correlate import _finding_to_dict, collect_facts
    rules = load_rules(Config(root=ROOT))
    found = [_finding_to_dict(f) for f in ctx.store.findings()] + list(extra_findings)
    return {c.rule_id: c for c in evaluate(rules, found, collect_facts(ctx.store, ctx.kb))}


@pytest.fixture
def on_lab_wifi(monkeypatch):
    monkeypatch.setattr(mod, "_wifi_links", lambda: [dict(LAB_AP)])


def test_attack_on_the_labs_own_access_point(tmp_path, serial, on_lab_wifi):
    """No Wi-Fi scan and no Kismet in this run: the appliance's own link is the partner."""
    ctx = make_ctx(tmp_path, kb=True)
    serial([det(mac=LAB_AP["bssid"])])
    EspSensor().run(ctx)
    c = chains(ctx)["esp_wifi_active_attack"]
    assert c.severity == "critical" and "LabNet" in c.narrative


@pytest.mark.parametrize("frames, times, severity, says", [
    ({LAB_AP["bssid"]: "own"}, 30, "low", "That is no attack"),
    ({LAB_AP["bssid"]: "unclear"}, 30, "medium", "no proof of an attack"),
    ({"02:00:00:00:00:77": "own"}, 30, "medium", "no proof of an attack"),   # another sender
    (None, 30, "medium", "no proof of an attack"),                          # no Kismet
    (None, 2, "low", "only heard a few times")])
def test_disconnect_frames_are_no_attack_by_their_number(tmp_path, serial, on_lab_wifi, frames,
                                                         times, severity, says):
    """An access point sends them itself, by the hundred. The sensor cannot tell."""
    ctx = make_ctx(tmp_path, kb=True, frames=frames)
    ctx.store.add_asset("10.0.0.1", mac=LAB_AP["bssid"], alive=True)
    seen_by_wifi_scan(ctx, LAB_AP["bssid"], "LabNet", 6)
    serial([det(mac=LAB_AP["bssid"], severity="critical")] * times)
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert f.severity == severity and says in f.detail
    assert f"deauth:{(frames or {}).get(LAB_AP['bssid'], 'unclear')}" in f.tags
    assert chains(ctx) == {}


@pytest.mark.parametrize("frames, severity", [
    ({"02:00:00:00:00:06": "own", "02:00:00:00:00:07": "own"}, "low"),
    ({"02:00:00:00:00:06": "own", "02:00:00:00:00:07": "forged"}, "medium"),
    ({"02:00:00:00:00:06": "own", "02:00:00:00:00:07": "unclear"}, "medium"), (None, "medium")])
def test_the_flood_that_names_nobody(tmp_path, serial, on_lab_wifi, frames, severity):
    ctx = make_ctx(tmp_path, frames=frames)
    serial([det(type="deauth_flood_aggregate", mac="", channel=6, severity="critical")] * 9)
    EspSensor().run(ctx)
    assert detections(ctx)[0].severity == severity


@pytest.mark.parametrize("gateway, count, severity", [
    ("10.0.0.1", 2, "info"), ("10.0.0.1", 3, "medium"), ("10.0.0.254", 2, "medium")])
def test_two_access_points_that_are_both_mine(tmp_path, serial, on_lab_wifi, gateway, count,
                                              severity):
    """The one the appliance uses and the router. A third, or an unexplained host that is an
    access point, may be the impostor."""
    ctx = make_ctx(tmp_path, kb=True)
    ctx.store.annotate("network", {"gateway": gateway})
    ctx.store.add_asset("10.0.0.1", mac="02:00:00:00:00:16", alive=True)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:16", "LabNet", 6)
    said = f"SSID advertised by {count} BSSIDs (thr 2)"
    serial([det(type="evil_twin", ssid="LabNet", mac=mac, severity="high", evidence=said)
            for mac in (LAB_AP["bssid"], "02:00:00:00:00:16")])
    EspSensor().run(ctx)
    assert {f.severity for f in detections(ctx)} == {severity} and chains(ctx) == {}
    assert all(("are yours" in f.detail) == (severity == "info") for f in detections(ctx))


@pytest.mark.parametrize("scanned", [True, False])
@pytest.mark.parametrize("mac, severities", [("02:00:00:00:00:16", {"info"}),
                                            ("02:00:00:00:00:77", {"medium", "high"})])
def test_the_router_is_known_without_a_host_scan(tmp_path, serial, on_lab_wifi, monkeypatch, mac,
                                                 severities, scanned):
    monkeypatch.setattr(mod, "_router", lambda: ("10.0.0.1", "02:00:00:00:00:16"))
    ctx = make_ctx(tmp_path, kb=True)
    if scanned:
        seen_by_wifi_scan(ctx, mac, "LabNet", 6)
    serial([det(type="evil_twin", ssid="LabNet", mac=m, severity="high",
                evidence="SSID advertised by 2 BSSIDs (thr 2)") for m in (LAB_AP["bssid"], mac)])
    EspSensor().run(ctx)
    assert {f.severity for f in detections(ctx)} == severities
    assert not scanned or bool(chains(ctx)) is ("high" in severities)


def test_attack_with_a_scanned_hosts_address(tmp_path, serial, on_lab_wifi):
    ctx = make_ctx(tmp_path, kb=True)
    ctx.store.add_asset("10.0.0.44", mac="02:00:00:00:00:44", alive=True)
    serial([det(mac="02:00:00:00:00:44"), det(mac="02:00:00:00:00:45")])
    EspSensor().run(ctx)
    c = chains(ctx)["esp_attack_from_inventory_host"]
    assert (c.target, c.severity) == ("10.0.0.44", "high")
    assert "02:00:00:00:00:44" in c.narrative

    # a few stray frames with a host's address do not make it an attacker
    mild = make_ctx(tmp_path / "mild", kb=False)
    mild.kb = RunKB(KnowledgeBase(tmp_path / "kb2.sqlite"), "t")
    mild.store.add_asset("10.0.0.44", mac="02:00:00:00:00:44", alive=True)
    serial([det(mac="02:00:00:00:00:44", severity="medium")])
    EspSensor().run(mild)
    assert any("asset:10.0.0.44" in f.tags for f in mild.store.findings())
    assert chains(mild) == {}


def test_twin_of_the_lab_network_only(tmp_path, serial, on_lab_wifi):
    ctx = make_ctx(tmp_path, kb=True)
    serial([det(type="evil_twin", ssid="LabNet", mac="02:00:00:00:00:66")])
    EspSensor().run(ctx)
    c = chains(ctx)["esp_lab_network_twin"]
    assert c.target == "LabNet" and c.severity == "medium"
    assert "02:00:00:00:00:66" in c.narrative and LAB_AP["bssid"] in c.narrative

    other = make_ctx(tmp_path / "other", kb=False)
    other.kb = RunKB(KnowledgeBase(tmp_path / "kb2.sqlite"), "t")
    other.store.add_asset("02:00:00:00:00:08", kind="wifi_ap", mac="02:00:00:00:00:08",
                          ssid="Neighbour", channel="6")       # seen by the Wi-Fi scan
    serial([det(type="evil_twin", ssid="Neighbour", mac="02:00:00:00:00:66")])
    EspSensor().run(other)
    assert chains(other) == {}


def test_an_attack_and_a_twin_on_one_network_are_one_story(tmp_path, serial, on_lab_wifi):
    """The frames of the attack name no network: the finding gets it from the access point."""
    attack = det(mac=LAB_AP["bssid"], ssid="", severity="high")
    twin = det(type="evil_twin", ssid="LabNet", mac="02:00:00:00:00:66")
    ctx = make_ctx(tmp_path, kb=True)
    serial([attack, twin])
    EspSensor().run(ctx)
    c = chains(ctx)["radio_twin_attack"]
    assert (c.target, c.severity) == ("LabNet", "critical")
    assert LAB_AP["bssid"] in c.narrative and "02:00:00:00:00:66" in c.narrative
    flood = next(f for f in detections(ctx) if f.type == "deauth_flood_src")
    assert "ssid:LabNet" in flood.tags and "SSID=-" in flood.detail

    for name, frames in (("own", {LAB_AP["bssid"]: "own"}), ("unclear", None)):
        other = make_ctx(tmp_path / name, frames=frames)
        other.kb = RunKB(KnowledgeBase(tmp_path / f"{name}.sqlite"), "t")
        serial([attack, twin])
        EspSensor().run(other)
        assert "radio_twin_attack" not in chains(other)


def test_a_message_in_the_name_of_a_neighbour_gets_no_network(tmp_path, serial, on_lab_wifi):
    ctx = make_ctx(tmp_path)
    serial([det(mac="02:00:00:00:00:77", ssid="", severity="high")])
    EspSensor().run(ctx)
    assert not any(t.startswith("ssid:") for f in detections(ctx) for t in f.tags)


def test_the_labs_own_access_point_is_never_the_impostor(tmp_path, serial, on_lab_wifi):
    """Two access points announce LabNet, and the sensor names the one the appliance uses,
    which is also a scanned host. It is not known which of them is meant to be there."""
    ctx = make_ctx(tmp_path, kb=True)
    ctx.store.add_asset("10.0.0.1", mac=LAB_AP["bssid"], alive=True)
    seen_by_wifi_scan(ctx, LAB_AP["bssid"], "LabNet", 6)
    twin = det(type="evil_twin", ssid="LabNet", mac=LAB_AP["bssid"], severity="critical")
    serial([twin])
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert (f.target, f.severity) == ("LabNet", "medium") and "lab_match:own_twin" in f.tags
    assert not [t for t in f.tags if t.startswith("asset:")]
    assert " mac=- " in f.evidence and f"own_access_point={LAB_AP['bssid']}" in f.evidence
    assert f"The sensor named {LAB_AP['bssid']}." in f.detail and "second access point" in f.detail
    assert rf(ctx)["detections"][0]["source"] == "LabNet"
    assert chains(ctx) == {}

    serial([twin, det(type="evil_twin", ssid="LabNet", mac="02:00:00:00:00:66")])
    EspSensor().run(ctx)
    (c,) = chains(ctx).values()                                # now the other one is known too
    assert c.rule_id == "esp_lab_network_twin" and c.severity == "medium"
    assert "Reported by the sensor: 02:00:00:00:00:66." in c.narrative


@pytest.mark.parametrize("mac,words", [
    ("02:00:00:00:00:44", "If host 10.0.0.44 is not meant to be an access point, check it"),
    ("02:00:00:00:00:99", "The address is this appliance's own.")])
def test_a_twin_with_an_address_of_the_lab(tmp_path, serial, on_lab_wifi, monkeypatch, mac, words):
    monkeypatch.setattr(mod, "_own_macs", lambda: {"02:00:00:00:00:99"})
    ctx = make_ctx(tmp_path, kb=True)
    ctx.store.add_asset("10.0.0.44", mac="02:00:00:00:00:44", alive=True)
    serial([det(type="evil_twin", ssid="Any", mac=mac, severity="high")])
    EspSensor().run(ctx)
    (f,) = detections(ctx)
    assert (f.target, f.severity) == ("Any", "medium") and words in f.detail
    assert chains(ctx) == {}


def test_a_wired_appliance_recognises_a_twin_too(tmp_path, serial):
    ctx = make_ctx(tmp_path, kb=True)
    ctx.store.add_asset("10.0.0.1", mac=ROUTER, alive=True)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:06", "LabNet", 6)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:66", "LabNet", 11)
    serial([det(type="evil_twin", ssid="LabNet", mac="02:00:00:00:00:66", channel=11)])
    EspSensor().run(ctx)
    c, = chains(ctx).values()
    assert c.rule_id == "esp_lab_network_twin"
    assert "Known to belong to the lab: 02:00:00:00:00:06." in c.narrative


@pytest.mark.parametrize("ssid,channel,match,severity,chain", [
    ("Neighbour", 11, "none", "low", None),
    ("Neighbour", 6, "none", "low", None),                     # so the channel adds nothing
    ("", 6, "channel", "medium", None),                        # hidden: could be the lab's
    ("LabNet", 11, "ssid", "critical", "critical")])
def test_only_attacks_tied_to_the_lab_become_a_chain(tmp_path, serial, on_lab_wifi, ssid, channel,
                                                     match, severity, chain):
    """The Wi-Fi scan lists every access point in range, the neighbours' included."""
    ctx = make_ctx(tmp_path, kb=True)
    seen_by_wifi_scan(ctx, "02:00:00:00:00:77", ssid, channel)
    serial([det(mac="02:00:00:00:00:77", channel=channel, severity="critical")])
    EspSensor().run(ctx)
    f, = detections(ctx)
    assert f"lab_match:{match}" in f.tags and f.severity == severity
    got = {k: c.severity for k, c in chains(ctx).items()}
    assert got == ({"esp_wifi_active_attack": chain} if chain else {})


@pytest.mark.parametrize("seen", [False, True])
def test_only_access_points_on_the_air_become_facts(tmp_path, serial, seen):
    """One that is merely listed in the settings may have been switched off long ago."""
    ctx = make_ctx(tmp_path, kb=True, wifi_own_networks="02:00:00:00:00:06, LabNet")
    if seen:
        seen_by_wifi_scan(ctx, "02:00:00:00:00:06", "LabNet", 11)
    serial([HB])
    EspSensor().run(ctx)
    facts = [{k: v for k, v in f.attributes.items() if k != "sources"}
             for f in ctx.kb.get_facts("wifi_ap")]
    assert facts == ([{"bssid": "02:00:00:00:00:06", "role": "ap", "lab": "yes",
                       "observed": "address", "ssid": "LabNet", "channel": "11"}] if seen else [])


def test_beacon_flood_on_the_lab_channel_only(tmp_path, serial, on_lab_wifi):
    ctx = make_ctx(tmp_path, kb=True)
    serial([det(type="beacon_ssid_spam", channel=6), det(type="beacon_flood", channel=1)])
    EspSensor().run(ctx)
    c = chains(ctx)["esp_beacon_flood_on_lab_channel"]
    assert (c.target, c.severity) == ("6", "medium") and "beacon_ssid_spam" in c.narrative


@pytest.mark.parametrize("mac,confirmed", [(LAB_AP["bssid"], True),
                                           ("02:00:00:00:00:77", False)])
def test_two_sensors_agree(tmp_path, serial, on_lab_wifi, mac, confirmed):
    ctx = make_ctx(tmp_path, kb=True)
    serial([det(mac=mac, channel=11)])
    EspSensor().run(ctx)
    alert = {"module": "blue.kismet_monitor", "type": "wireless_alert", "severity": "medium",
             "target": mac, "title": "", "evidence": "", "tags": ["alert:DEAUTHFLOOD"]}
    got = chains(ctx, [alert])
    assert ("wifi_attack_seen_by_two_sensors" in got) is confirmed      # not a neighbour's
    for says in ("own", "unclear"):              # two counters of the same harmless frames
        alert["tags"] = ["alert:DEAUTHFLOOD", f"deauth:{says}"]
        assert "wifi_attack_seen_by_two_sensors" not in chains(ctx, [alert])
    if confirmed:
        assert "DEAUTHFLOOD" in got["wifi_attack_seen_by_two_sensors"].narrative


def test_plugin_never_imports_the_dashboard():
    for path in (ROOT / "plugins/blue/esp_sensor.py", ROOT / "core/esp_link.py"):
        assert not re.search(r"^\s*(from|import)\s+(dashboard|plugins)", path.read_text(), re.M)


# --- who watches 5 GHz -----------------------------------------------------------
def _five(tmp_path, serial, monkeypatch, far):
    monkeypatch.setattr(EspSensor, "_ask_engine",
                        lambda self, ctx, got, ended: mod.verdicts.Window(addition=True, far=far))
    ctx = make_ctx(tmp_path, esp_active_sweep=False)
    serial([HB, HB_LATE])
    EspSensor().run(ctx)
    return rf(ctx)["notes"][-1], mod.record.of(ctx.store.to_dict())["proof"]


def test_what_is_missing_for_5_ghz_is_one_sentence(tmp_path, serial, monkeypatch):
    note, kept = _five(tmp_path, serial, monkeypatch, None)
    assert note == ("The sensor hears 2.4 GHz. No ear for 5 GHz. To listen there, plug in a USB "
                    "stick for 5 GHz.") and "far" not in kept


def test_the_stick_that_watched_5_ghz_is_named_and_kept(tmp_path, serial, monkeypatch):
    far = {"heard_s": 300.0, "channel": 36, "learning": False, "alone": False}
    note, kept = _five(tmp_path, serial, monkeypatch, far)
    assert note == "On 5 GHz a USB stick has watched for attacks, on channel 36."
    assert kept["far"] == far
