# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors in a scan: the module blue.side_doors and its block in the report."""
import json
import logging
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.config import Config
from core.findings import severity_counts
from core.radio import client, record
from core.radio.known import Device, Heard, Home, Known, Point
from core.schema import RunResult
from core.store import Store
from plugins.blue import side_doors
from reporting import report_engine, risk
from reporting.radio import sections
from tests.radio import helpers
from tests.radio.helpers import START, sim

BOTH = ("red.wifi_scan", "blue.kismet_monitor")
OLD_IP = "192.0.2.30"                      # the lamp's
SECOND = "00:00:5E:00:53:E1"               # an access point that nobody knows
EVIL = "\"><img src=x>[a](http://b)\u202e"


class Scan:
    """A run that has come as far as this module, with everything that it reads."""

    def __init__(self, root, monkeypatch, *ears, recon=True, seconds=(30.0, 90.0)):
        self.config = Config(root=root)
        self.config.results_dir.mkdir(parents=True, exist_ok=True)
        self.devices = [replace(d, last_seen=START - 3600) for d in helpers.devices()]
        self.home = helpers.home()
        run = RunResult(run_id="2027-01-15_08-00_test_000001", workflow="full_audit",
                        started_at="2027-01-15T08:00:00Z", target="192.0.2.0/24")
        self.store = Store(run, self.config.results_dir / "now.json")
        steps = [{"module": "red.recon_nmap", "status": "ran", "seconds": 3900.0}] \
            if recon else []
        steps += [{"module": m, "status": "ran", "seconds": s + 9, "reason": ""}
                  for m, s in zip(ears or BOTH, seconds)]
        self.steps = steps
        self.store.annotate("steps", steps)
        self.store.annotate("network", {"gateway": "192.0.2.1", "scanner_ips": ["192.0.2.9"],
                                        "lans": ["192.0.2.0/24"]})
        if recon:
            self.store.annotate("recon", {"hosts_alive": 3})
            self.host("192.0.2.1", sim.ROUTER, device_type="Router")
        monkeypatch.setattr(side_doors, "utcnow_iso", lambda: "2027-01-15T10:00:00Z")
        monkeypatch.setattr(side_doors, "known",
                            lambda config: Known(tuple(self.devices), ready=True))
        monkeypatch.setattr(side_doors, "home", lambda config, book=None: self.home)

    # --- what the steps before it have found
    def host(self, ip, mac, **more):
        self.store.add_asset(ip, mac=mac, kind="host", alive=True, open_ports=[80], **more)

    def point(self, bssid, ssid="", encryption="WPA2", *, channel="6", signal="-60",
              ear="airodump-ng", beacons=20, **extra):
        self.store.add_asset(bssid, kind="wifi_ap", mac=bssid, ssid=ssid, encryption=encryption,
                             channel=channel, signal=signal, alive=True, extra={
                                 "observed_by": ear, "beacons": beacons, **extra})

    def client(self, mac, bssid, packets=50):
        self.store.add_asset(mac, kind="wifi_client", mac=mac, signal="-60", alive=True,
                             extra={"observed_by": "airodump-ng", "bssid": bssid,
                                    "packets": packets})

    def router(self):
        self.point(sim.ROUTER, sim.OWN_NAME)
        return self

    def lamp(self, encryption="OPEN", **more):
        self.router().point(sim.LAMP_HOTSPOT, more.pop("ssid", "lamp fallback"), encryption,
                            **{"channel": "1", "signal": "-81", **more})
        return self

    # --- the module
    def run(self):
        ctx = SimpleNamespace(config=self.config, store=self.store, target="192.0.2.0/24",
                              log=logging.getLogger("test"))
        module = side_doors.SideDoors()
        assert module.is_available(ctx) == (True, "")
        module.run(ctx)
        self.record = self.store.annotation("radio")["doors"]
        self.found = [f for f in self.store.findings() if f.module == "blue.side_doors"]
        assert not any(f.type == "module_error" for f in self.found), self.found
        json.dumps(self.store.to_dict())       # plain data only
        return self

    @property
    def doors(self):
        return self.record["doors"]

    def saved(self):
        return {**json.loads(json.dumps(self.store.to_dict())),
                "finished_at": "2027-01-15T10:00:01Z"}

    def block(self, **extra):
        found = [s for s in sections(self.saved(), extra) if s["key"] == "doors"]
        return found[0] if found else None


@pytest.fixture
def scan(tmp_path, monkeypatch):
    return lambda *ears, **more: Scan(tmp_path, monkeypatch, *ears, **more)


# --------------------------------------------------------------------------- #
# the lamp that left
# --------------------------------------------------------------------------- #
def test_a_lamp_that_left_and_offers_an_open_hotspot(scan):
    s = scan().lamp().run()
    door, finding = s.doors[0], s.found[0]
    assert len(s.doors) == len(s.found) == 1
    assert (door["sure"], door["where"], door["level"]) == (True, "left", "bad")
    assert (finding.type, finding.severity, finding.target) == (
        "own_device_hotspot", "high", sim.LAMP_HOTSPOT)
    assert finding.title == "lamp opened its own hotspot, without a password"
    assert finding.detail.startswith("Smart devices do this") and \
        "did not answer that scan" in finding.detail
    assert finding.evidence == "device=lamp; channel=1; heard_by=airodump-ng"
    assert (s.record["state"], s.record["headline"], s.record["level"]) == (
        "ok", "Open hotspot: lamp", "bad")
    assert s.record["since"] == START and s.record["until"] == START + 7200
    assert (s.record["known"], s.record["no_mac"], s.record["others"]) == (5, 0, 0)
    assert s.record["checked"] == {"at": START + 65 * 60, "seconds": 120, "channels": "all",
                                   "five": [], "bands": {"2.4": "listened", "5": "none"},
                                   "networks": 2, "own_heard": True, "problem": ""}
    assert door["last"] == START + 65 * 60 and (door["seen"], door["looks"]) == (1, 1)


def test_the_finding_counts_for_the_network_and_spoils_nobodys_grade(scan):
    s = scan()
    lamp = next(i for i, d in enumerate(s.devices) if d.mac == sim.LAMP)
    s.devices[lamp] = replace(s.devices[lamp], air=Heard(START - 9, sim.ROUTER, -60, "x"))
    s.host(OLD_IP, sim.LAPTOP)                 # today a laptop has the lamp's old address
    s.lamp().run()
    assert s.found[0].tags == [
        "radio", "doors", "wireless", "asset:192.0.2.1", f"own_device:{sim.LAMP.lower()}",
        "door:left", "open", f"left_ap:{sim.ROUTER}"]
    run = s.saved()
    assert severity_counts(run["findings"])["high"] == 1
    before = {**run, "findings": []}
    assert {ip: h["grade"] for ip, h in risk.grade_run(run)["hosts"].items()} == \
        {ip: h["grade"] for ip, h in risk.grade_run(before)["hosts"].items()}


@pytest.mark.parametrize("encryption, beacons, severity, lock", [
    ("OPEN", 20, "high", "open"), ("WPA2", 20, "medium", "protected"),
    ("", 20, "medium", "cipher_unknown"),
    ("OPEN", 0, "medium", "cipher_unknown")])  # one unprotected frame proves nothing
def test_open_protected_and_not_known_are_three_things(scan, encryption, beacons, severity, lock):
    s = scan().lamp(encryption, beacons=beacons).run()
    assert [f.severity for f in s.found] == [severity] and lock in s.found[0].tags
    assert ("without a password" in s.found[0].title) is (lock == "open")
    password = s.block()["rows"][0][2]
    assert password == {"open": "none", "protected": "asks for one"}.get(lock, "not known")


def test_the_mark_own_network_of_the_wifi_scan_hides_nothing(scan):
    s = scan().lamp(network="own",
                    own_because="its access point is the scanned host 192.0.2.30").run()
    assert len(s.doors) == len(s.found) == 1


def test_an_open_network_that_was_reported_already_is_no_second_finding(scan):
    s = scan().lamp()
    s.store.add_finding("red.wifi_scan", "wifi_open", "medium", sim.LAMP_HOTSPOT, "Open Wi-Fi")
    s.run()
    assert s.found == [] and len(s.doors) == 1


def test_the_list_of_networks_says_whose_hotspot_it_is(scan):
    s = scan().lamp().run()
    rows = [a for a in s.store.assets() if a.ip == sim.LAMP_HOTSPOT]
    assert len(rows) == 1 and rows[0].kind == "wifi_ap"
    assert rows[0].extra["hotspot_of"] == "lamp"
    assert rows[0].extra["hotspot_of_key"] == sim.LAMP.lower()
    assert rows[0].extra["observed_by"] == "airodump-ng"


# --------------------------------------------------------------------------- #
# how sure, and why
# --------------------------------------------------------------------------- #
def test_without_a_search_for_hosts_nobody_knows_whether_it_left(scan):
    s = scan(recon=False).lamp(channel="6").run()
    assert not s.doors[0]["sure"] and s.doors[0]["where"] == "unknown"
    assert "nobody has looked whether" in s.doors[0]["why"]
    assert s.found[0].severity == "medium" and "door:unknown" in s.found[0].tags
    assert "probably" in s.found[0].title


def test_the_roll_call_asked_again_and_that_settles_it(scan):
    def ask(answer):
        s = scan()
        s.host(OLD_IP, sim.LAMP)               # it answered when the scan began
        s.lamp(channel="6")
        if answer is None:
            return s.run().doors[0]
        s.store.set("rollcall.missing", {} if answer else {sim.LAMP: {"asked": True}})
        s.store.annotate("radio", {"rollcall": {"state": "ok", "asked": {
            "n": 1, "back": [{"mac": sim.LAMP}] if answer else []}}})
        s.run()
        assert s.record["asked"] == {sim.LAMP: answer}
        assert s.store.annotation("radio")["rollcall"]["state"] == "ok"
        return s.doors[0]
    assert not ask(None)["sure"] and "answered when the scan began" in ask(None)["why"]
    assert ask(False)["sure"] and "asked once more and did not answer" in ask(False)["why"]
    assert not ask(True)["sure"] and ask(True)["where"] == "beside"


@pytest.mark.parametrize("missing, radio", [
    ("odd", "odd"), ([1], {"rollcall": "odd"}), ({"x": 1, sim.LAMP: "y"}, {"rollcall": {}}),
    ({sim.LAMP: {"asked": "yes"}}, {"rollcall": {"asked": {"back": [1, {"mac": 5}]}}}),
    ({sim.LAMP: {"asked": False}}, {"rollcall": {"asked": [1]}})])
def test_an_odd_word_of_the_roll_call_changes_nothing(scan, missing, radio):
    s = scan().lamp()
    s.store.set("rollcall.missing", missing)
    s.store.annotate("radio", radio)
    s.run()
    assert s.record["asked"] == {} and s.doors[0]["sure"]


def test_a_scan_that_pushed_it_off_says_so(scan):
    s = scan()
    s.host(OLD_IP, sim.LAMP)
    s.store.add_finding("red.recon_nmap", "scan_side_effect", "info", "192.0.2.0/24", "x",
                        evidence=f"stopped_answering={OLD_IP}")
    s.lamp().run()
    assert "Its hotspot was heard 65 min later." in s.doors[0]["why"]
    assert "The scan may have pushed it off." in s.found[0].detail


def test_a_hotspot_beside_the_own_wifi_belongs_to_that_host(scan):
    s = scan().lamp(channel="6")
    s.host(OLD_IP, sim.LAMP, extra={"wifi": {"role": "client", "ap": sim.ROUTER,
                                             "signal": "-80"}})
    s.run()
    assert s.doors[0]["where"] == "beside" and s.found[0].severity == "medium"
    assert "offers its own hotspot" in s.found[0].title
    tags = s.found[0].tags
    assert next(t for t in tags if t.startswith("asset:")) == f"asset:{OLD_IP}"
    assert "own_network" in tags and not any(t.startswith("left_ap:") for t in tags)


def test_a_copy_of_a_connected_lamp_is_never_called_its_hotspot(scan):
    s = scan().lamp(signal="-40")
    s.client(sim.LAMP, sim.ROUTER)
    s.run()
    assert s.doors[0]["imitated"] and not s.doors[0]["sure"] and s.found[0].severity == "medium"
    assert "somebody imitates it" in s.found[0].detail
    row = next(a for a in s.store.assets() if a.ip == sim.LAMP_HOTSPOT)
    assert "hotspot_of" not in row.extra


def test_a_printer_that_always_offers_one_is_no_finding(scan):
    s = scan().router()
    s.devices.append(Device("p", "00:00:5E:00:53:60", "192.0.2.60", "printer", "printer",
                            last_seen=START, here=True))
    s.host("192.0.2.60", "00:00:5E:00:53:60")
    s.point("02:00:5E:00:53:60", "DIRECT-ab-Printer")
    s.run()
    assert s.found == [] and s.doors[0]["level"] == "note" and s.record["level"] == "note"
    assert "left" not in json.dumps(s.doors[0]["title"] + s.doors[0]["why"])


def test_own_equipment_is_no_side_door(scan):
    s = scan()
    s.home = Home({**s.home.points, "00:00:5E:00:53:70": Point("00:00:5E:00:53:70", "", 6,
                                                               "router")},
                  s.home.names, s.home.router, frozenset({sim.PI, "00:00:5E:00:53:51"}),
                  s.home.link, True)
    s.router()
    s.point("02:00:5E:00:53:01", "Lab-Guests", "OPEN")      # the router's guest network
    s.point("00:00:5E:00:53:51", "Sentinel", "OPEN")        # this box, beside the laptop
    s.point(sim.LAMP_HOTSPOT, sim.OWN_NAME)                 # a repeater with the own name
    s.run()
    assert s.doors == [] and s.found == []


def test_a_device_of_another_place_is_not_ours_here(scan):
    s = scan().lamp()
    s.devices = [replace(d, here=False) if d.mac == sim.LAMP else d for d in s.devices]
    s.run()
    assert s.doors == [] and s.record["others"] == 1 and s.record["known"] == 4


# --------------------------------------------------------------------------- #
# somebody else's Wi-Fi
# --------------------------------------------------------------------------- #
def _on_second(s, *macs):
    s.router().point(SECOND, "Upstairs")
    for mac in macs:
        s.client(mac, SECOND)
    return s.run()


def test_many_on_an_unknown_access_point_is_a_question_and_no_accusation(scan):
    s = scan()
    macs = [f"00:00:5E:00:53:{n:02X}" for n in range(0x80, 0x85)]
    s.devices += [Device(m, m, "", f"thing {m[-2:]}", "smart_device", here=True) for m in macs]
    _on_second(s, *macs)
    assert s.doors == [] and s.found == []
    assert s.record["unknown_point"] == {"bssid": SECOND, "count": 5, "ssid": "Upstairs",
                                         "channel": 6}
    assert "5 of your devices use an access point that is not known as yours. Is it yours? " \
        "Answer it in the dashboard, page Radio." in s.block()["notes"]


def test_one_on_another_wifi_is_told_in_the_report_and_is_no_finding(scan):
    s = _on_second(scan(), sim.CAMERA)
    assert s.found == [] and s.record["unknown_point"] is None
    assert [(d["kind"], d["level"]) for d in s.doors] == [("elsewhere", "note")]
    block = s.block()
    assert block["lead"].startswith("camera was heard on another Wi-Fi.")
    assert block["rows"][0][:2] == ["camera", "on the Wi-Fi “Upstairs”, channel 6"]
    row = next(a for a in s.store.assets() if a.ip == SECOND)
    assert "hotspot_of" not in row.extra


# --------------------------------------------------------------------------- #
# how well it listened
# --------------------------------------------------------------------------- #
def test_steps_that_could_not_listen_are_no_all_clear(scan):
    s = scan()
    for step in s.steps[1:]:
        step.update(status="skipped", reason="the adapter is busy. Another scan has it.")
    s.run()
    assert (s.record["state"], s.record["headline"], s.record["level"]) == (
        "unavailable", "Not checked", "none")
    assert s.record["why"] == "This scan could not listen: the adapter is busy."
    assert s.found == [] and s.doors == [] and s.record["checked"] is None
    assert s.block()["lead"] == \
        "Not checked in this scan. This scan could not listen: the adapter is busy."


def test_a_scan_without_a_listening_step(scan):
    s = scan()
    del s.steps[1:]
    s.run()
    assert s.record["why"] == "No step of this scan could listen to Wi-Fi." and s.found == []


@pytest.mark.parametrize("ears, channel, seconds, said", [
    (BOTH, "", (30.0, 90.0), (120, "all")), (BOTH, "6", (30.0, 90.0), (120, "all")),
    (BOTH[:1], "6", (30.0,), (30, [6])), (BOTH[:1], "", (30.0,), (30, "all")),
    (BOTH[:1], "1,6", (30.0,), (30, [1, 6])),
    (BOTH[1:], "", (3.0,), (12, "all"))])      # stopped after 12 of its 90 seconds
def test_how_long_and_where_it_listened(scan, ears, channel, seconds, said):
    s = scan(*ears, seconds=seconds)
    s.config.wifi_scan_channel = channel
    s.router().run()
    assert (s.record["checked"]["seconds"], s.record["checked"]["channels"]) == said
    assert s.record["level"] == (
        "good" if said[1] == "all" and said[0] >= 26 else "none")


def test_nothing_heard_and_a_deaf_ear(scan):
    quiet = scan().router().run()
    assert quiet.record["headline"] == "None heard, all channels"
    assert quiet.block()["lead"] == (
        "No hotspot of your 5 known devices was heard. "
        "Listened for 2 min over all 2.4 GHz channels.")
    deaf = scan().run()
    assert deaf.record["headline"] == "Heard no Wi-Fi at all" and deaf.record["level"] == "warn"
    assert "so it says nothing about side doors" in deaf.block()["lead"]
    away = scan()
    away.point(sim.NEIGHBOUR, sim.NEIGHBOUR_NAME)
    away.run()
    assert away.block()["lead"].endswith("Is the router on, and the box at home?")
    assert away.block()["notes"][-1] == "Other networks nearby, not listed: 1."


def test_before_any_scan_found_a_device(scan):
    s = scan().lamp()
    s.devices = []
    s.run()
    assert (s.record["state"], s.record["headline"]) == ("waiting", "No known devices yet")
    assert s.block()["lead"].startswith("No scan has found your devices yet.")


# --------------------------------------------------------------------------- #
# earlier scans, other worlds, damage
# --------------------------------------------------------------------------- #
def _keep(s, name, day):
    run = s.saved()
    at = f"2027-01-{day:02d}T0"
    run.update(run_id=name, started_at=f"{at}8:00:00Z", finished_at=f"{at}9:00:00Z")
    (s.config.results_dir / f"{name}.json").write_text(json.dumps(run))


def test_it_tells_in_how_many_scans_it_was_heard(scan):
    _keep(scan().lamp("WPA2"), "one", 10)
    _keep(scan().router().run(), "two", 11)
    (scan().config.results_dir / "broken.json").write_text('{"run_id": "x", "assets": [')
    s = scan().lamp("WPA2").run()
    assert (s.doors[0]["seen"], s.doors[0]["looks"]) == (2, 3)
    assert s.doors[0]["first"] < START - 4 * 86400
    assert s.block()["rows"][0][5] == "2 of 3" and "first on 10 Jan 2027" in s.block()["rows"][0][4]


def test_what_only_an_earlier_scan_heard_is_not_in_this_one(scan):
    _keep(scan().lamp(), "one", 10)
    for now in (scan().router().run(), scan().run()):         # the second hears nothing at all
        assert now.doors == [] and now.found == []


def test_it_never_asks_the_engine(scan, monkeypatch):
    def no(*args, **more):
        raise AssertionError("the scan must work without the dashboard")
    for name in ("live", "ask", "watch"):
        monkeypatch.setattr(client, name, no)
    assert len(scan().lamp().run().found) == 1


def test_it_reads_the_real_address_book_and_the_own_network(scan, tmp_path):
    s = scan()
    s.host(OLD_IP, sim.LAMP, vendor="Espressif Inc.", hostname="lamp",
           extra={"wifi": {"role": "client", "ap": sim.ROUTER, "signal": "-60"}})
    s.host("192.0.2.40", sim.CAMERA, hostname="camera",
           extra={"wifi": {"role": "client", "ap": sim.ROUTER, "signal": "-60"}})
    _keep(s.router().run(), "one", 14)
    from core.radio import known as known_
    side_doors.known, side_doors.home = known_.known, known_.home     # put back by the fixture
    now = Scan.__new__(Scan)
    now.__dict__.update(s.__dict__)
    now.store = Store(RunResult(run_id="now", workflow="x", started_at="2027-01-15T08:00:00Z",
                                target="192.0.2.0/24"), s.config.results_dir / "now.json")
    for key in ("steps", "network", "recon"):
        now.store.annotate(key, s.store.annotation(key))
    now.host("192.0.2.1", sim.ROUTER, device_type="Router")
    now.lamp().run()
    assert now.doors[0]["title"] == "lamp opened its own hotspot, without a password"
    assert (now.doors[0]["seen"], now.doors[0]["looks"], now.record["known"]) == (1, 2, 3)


def test_a_real_run_without_ears_ends_well(tmp_path):
    from core.orchestrator import run_workflow
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text("doors: {steps: [blue.side_doors]}")
    run = run_workflow("doors", None, Config(root=tmp_path)).to_dict()
    assert [(s["module"], s["status"]) for s in run["stats"]["steps"]] == [
        ("blue.side_doors", "ran")]
    assert run["stats"]["radio"]["doors"]["headline"] == "Not checked"
    assert not [f for f in run["findings"] if f["module"] == "blue.side_doors"]


def test_an_error_costs_only_this_step(scan, monkeypatch):
    s = scan().lamp()
    monkeypatch.setattr(side_doors, "known", lambda config: 1 / 0)
    side_doors.SideDoors().run(SimpleNamespace(config=s.config, store=s.store, target="",
                                               log=logging.getLogger("test")))
    assert [(f.type, f.severity) for f in s.store.findings()] == [("module_error", "low")]


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def test_the_block_of_one_door(scan):
    s = scan().lamp()
    s.point(sim.NEIGHBOUR, sim.NEIGHBOUR_NAME)
    s.client("00:00:5E:00:53:77", sim.LAMP_HOTSPOT)
    s.devices.append(Device("192.0.2.77", "", "192.0.2.77", "tablet", here=True))
    block = s.run().block()
    assert block["title"] == "Side doors" and block["level"] == "bad"
    assert block["lead"].startswith("lamp opened its own hotspot, without a password. Smart ")
    assert dict(block["facts"]) == {
        "Listened": "2 min over all 2.4 GHz channels",
        "Compared with": "5 known devices; 1 more has no known radio address",
        "Networks heard": "3, 1 of them not known as yours"}
    device, what, password, signal, when, scans, why = block["rows"][0]
    assert (device, what, password, signal, scans) == (
        "lamp", "own hotspot “lamp fallback”, channel 1. 1 device was using it.", "none",
        "weak (-81 dBm)", "1 of 1")
    assert why == s.doors[0]["why"] and "first" not in when
    assert block["notes"][0].startswith("What to do with lamp: Unplug it")
    assert "Nobody tried a password." in block["notes"]


def test_a_device_that_was_renamed_later_has_its_new_name_in_the_table(scan):
    block = scan().lamp().run().block(names={sim.LAMP.lower(): "bedside lamp"})
    assert block["rows"][0][0] == "bedside lamp" and block["lead"].startswith("lamp opened")


def test_the_block_of_several_doors(scan):
    s = scan().lamp()
    s.point("00:00:5E:00:53:41", "", "WPA2", channel="1")     # the camera, not sure
    _on_second(s, sim.LAPTOP)
    s.run()
    block = s.block()
    assert block["lead"].startswith("1 open hotspot, 2 in all, the worst first. lamp opened ")
    assert "Without a password, anybody nearby can get at the device" in block["lead"]
    assert [r[0] for r in block["rows"]][:2] == ["lamp", "Probably camera"]
    assert block["rows"][1][1] == "own hotspot with a hidden name, channel 1"


def test_foreign_names_stay_plain_text(scan):
    s = scan().lamp(ssid=EVIL)
    lamp = next(i for i, d in enumerate(s.devices) if d.mac == sim.LAMP)
    s.devices[lamp] = replace(s.devices[lamp], name="<b>lamp</b>|`x`\n#")
    s.run()
    assert s.doors[0]["ssid"].startswith('"><img src=x>') and "\u202e" not in str(s.doors)
    assert "img" not in s.found[0].title + s.found[0].detail + s.found[0].evidence
    assert "img" not in s.record["headline"]
    context = report_engine.build_context(s.saved())
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert "<img src=x>" not in html and "<b>lamp" not in html and "own hotspot" in html
    assert "<img" not in text and "[a](http" not in text
    assert "<b>" not in text.split("## Radio", 1)[1].split("\n## ", 1)[0]


def test_the_whole_report_shows_the_block_and_an_old_run_has_none(scan):
    run = scan().lamp().run().saved()
    context = report_engine.build_context(run)
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert 'id="radio-doors"' in html and "Other networks nearby, not listed: 0." in html
    assert "### Side doors" in text and "| lamp |" in text
    del run["stats"]["radio"]
    assert sections(run) == [] and record.of(run) == {}
    assert 'id="radio-doors"' not in report_engine.render_html(report_engine.build_context(run))
