# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call, the live side: the real engine, the simulated board, and scans written by hand."""
import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest

import core.hostdisc
from core.radio import history, known, rollcall_match, settings
from core.radio.known import Home, Known
from core.radio.part_rollcall import RollcallPart
from core.radio.parts import Part
from core.radio.rollcall_run import from_rows
from tests.radio import simboard as sim
from tests.radio.helpers import HIGH, START, Lab, home

HOUR = 3600
LAMP_ROW = {"mac": sim.LAMP, "key": sim.LAMP.lower(), "name": "lamp", "ip": "192.0.2.30",
            "kind": "Smart-home device", "signal": "fair", "now": False, "guess": "",
            "short": "did not answer", "why": "It did not answer.", "scan": True}


def iso(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat()


def scan(lab, *silent, at=START - HOUR, took=600, name="run-1", ears=True, tell=True,
         record=None, **more):
    """A finished scan of the whole network: everybody in the address book has answered but
    ``silent``. With ``ears`` the USB adapter has heard them all at its end."""
    hosts, clients = [], []
    for d in lab.known.devices:
        air = {"role": "client", "ap": sim.ROUTER, "signal": "-60", "seen_by": "airodump-ng"}
        if d.mac == sim.ROUTER:
            air = {"role": "access point", "ap": sim.ROUTER, "seen_by": "airodump-ng"}
        if d.mac not in silent:
            hosts.append({"ip": d.ip, "mac": d.mac.lower(), "kind": "host", "alive": True,
                          "extra": {"discovery": {"confirmed": True},
                                    **({"wifi": air} if ears else {})}})
        elif ears:
            clients.append({"ip": d.mac, "mac": d.mac, "kind": "wifi_client", "signal": "-70",
                            "extra": {"bssid": sim.ROUTER, "observed_by": "airodump-ng"}})
    listen = [("blue.kismet_monitor", 91), ("red.wifi_scan", 39)] if ears else []
    run = {"schema_version": 1, "run_id": name, "workflow": "full_spectrum",
           "target": "192.0.2.0/24", "started_at": iso(at), "finished_at": iso(at + took),
           "findings": [], "assets": hosts + clients, "stats": {
               "status": "complete", "network": {"gateway": "192.0.2.1", "lans": [
                   "192.0.2.0/24"]},
               "recon": {"hosts_alive": len(hosts), "stages": {"discovery": 90}},
               "steps": [{"module": m, "status": "ran", "seconds": s, "chain_seconds": 0}
                         for m, s in [("red.recon_nmap", 200), *listen]],
               **({"radio": {"rollcall": record}} if record else {})}, **more}
    lab.config.results_dir.mkdir(parents=True, exist_ok=True)
    (lab.config.results_dir / f"{name}.json").write_text(json.dumps(run))
    if tell:
        lab.known = replace(lab.known, census={"id": name, "at": at, "end": at + took})
        lab.engine._due["facts"] = 0
    return run


def lab_with(tmp_path, *silent, addition=True, parts=(RollcallPart,), **how):
    lab = Lab(tmp_path, *parts, addition=addition)
    scan(lab, *silent, **how)
    return lab


def lines(lab, seconds, *stations, step=30):
    """The board's lines written by hand, in place of the simulated air: for crowds and for
    whole days."""
    on = {"t": "guard_status", "v": 1, "on": True, "ch": 6}
    router = {"mac": sim.ROUTER, "ap": True, "rssi": -50, "channel": 6, "n": 280, "ago": 0}
    rows = [router, *stations]
    for _ in range(int(seconds // step)):
        lab.time, lab.steady = lab.time + step, lab.steady + step
        lab.engine._waiting += [(lab.time, on), *(
            (lab.time, {"t": "wifi_roster", "part": i // 60, "of": 64,
                        "stations": rows[i:i + 60]}) for i in range(0, len(rows), 60))]
        lab.engine.step()


def station(address, **more):
    return {"mac": address, "rssi": -60, "bssid": sim.ROUTER, "n": 9, "d": 8, "ago": 0, **more}


def own_radios(lab):
    return [station(d.mac) for d in lab.known.devices if d.mac != sim.ROUTER]


def names(view):
    return [row["name"] for row in view["missing"]]


def lists(view):
    return {k: view[k] for k in ("run", "answered", "heard", "both", "unheard", "since_run",
                                 "missing_n", "unknown", "names")} | {"missing": names(view)}


# --------------------------------------------------------------------------- #
# with the addition: live
# --------------------------------------------------------------------------- #
def test_the_lamp_was_here_and_the_phone_came_later(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True)                       # it is ten o'clock
    for quiet in (sim.PHONE, sim.NEIGHBOUR, sim.FAR_NEIGHBOUR):
        lab.air.radios[quiet].on = False
    lab.run(65 * 60, step=30)
    scan(lab, sim.LAMP, sim.PHONE, at=START + 65 * 60, took=69 * 60)
    lab.run(7 * HOUR - 3 * 60, step=30)
    lab.air.radios[sim.PHONE].on = True                                    # two minutes past six
    lab.run(8 * 60, step=30)
    v = lab.view("rollcall")
    assert (v["state"], v["source"], v["headline"], v["level"], v["why"]) == (
        "ok", "live", "1 heard, no\u00a0answer", "note", "")
    assert names(v) == ["lamp"] and v["missing"][0]["now"] and v["since_run"] == 1
    assert (v["answered"], v["heard"], v["both"], v["unheard"]) == (3, 5, 3, 0)
    assert v["run"] == {"id": "run-1", "at": START + 3900, "end": START + 8040,
                        "workflow": "full_spectrum"}
    assert v["listened"] == {"seconds": 7 * HOUR, "by": "board"}
    assert "1 was perhaps not here when the scan asked." in v["notes"]


def test_who_has_left_long_ago_is_still_in_the_list_but_not_here_now(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True).run(600, step=30)
    scan(lab, sim.LAMP, at=START + 600, took=300)
    lab.run(1200, step=30)
    assert lab.view("rollcall")["missing"][0]["now"]
    lab.air.radios[sim.LAMP].on = False
    lab.run(1200, step=30)
    assert [r["now"] for r in lab.view("rollcall")["missing"]] == [False]


def test_who_leaves_just_before_the_scan_is_no_silent_device(tmp_path):
    """The next roster still tells of the half minute before the scan began."""
    lab = Lab(tmp_path, RollcallPart, addition=True).run(20 * 60 + 15, step=5)
    lab.air.scene("phone_leaves")
    scan(lab, sim.PHONE, at=lab.time + 2, took=60)
    lab.run(15 * 60, step=5)
    v = lab.view("rollcall")
    assert (v["source"], v["hinted"], names(v), v["headline"]) == (
        "live", 0, [], "All 4 we heard answered")


def test_all_that_were_heard_answered(tmp_path):
    lab = lab_with(tmp_path).run(900, step=30)
    v = lab.view("rollcall")
    assert (v["headline"], v["level"], v["heard"]) == ("All 5 we heard answered", "good", 5)
    assert v["names"]["both"][0] == {"key": sim.CAMERA.lower(), "name": "camera",
                                         "band": "2.4"}
    assert v["notes"] == ["This appliance itself is not counted."]
    lab.board.room = 3                                     # a full hall: some have no place
    lab.board.restart()
    lab.run(300, step=30)
    v = lab.view("rollcall")
    assert v["more"] and v["level"] == "none"


def test_it_says_that_it_has_only_begun_to_listen(tmp_path):
    lab = lab_with(tmp_path, ears=False).run(120)
    v = lab.view("rollcall")
    assert (v["state"], v["why"], v["answered"]) == (
        "learning", "After 10 minutes it says who is here.", None)
    assert v["headline"].startswith("Listening since ") and len(v["headline"]) == 21
    lab.run(600, step=30)
    assert lab.view("rollcall")["source"] == "live"


def test_other_kinds_of_scans_change_nothing(tmp_path):
    lab = lab_with(tmp_path, sim.LAMP, at=START - 2 * HOUR)
    here = ("192.0.2.1", sim.ROUTER)

    def look(seconds=120):
        lab.known = replace(known.known(lab.config, here), devices=lab.known.devices)
        lab.engine._due["facts"] = 0
        lab.run(seconds, step=30)
        return lists(lab.view("rollcall"))
    before = look(900)
    assert before["run"]["id"] == "run-1" and before["heard"] == 5
    for name, more in {
            "one": {"target": "192.0.2.5/32"}, "part": {"target": "192.0.2.0/28"},
            "stopped": {"stats": {"status": "stopped"}}, "running": {"finished_at": ""},
            "listened": {"stats": {"status": "complete", "steps": [
                {"module": "blue.passive_intel", "status": "ran", "seconds": 60}]}}}.items():
        scan(lab, sim.LAMP, sim.CAMERA, at=START - HOUR, name=f"run-{name}", tell=False, **more)
        assert look() == before, name
    lab.scan = {"run_id": "run-running"}
    lab.run(2)
    v = lab.view("rollcall")
    assert v["running"] and lists(v) == before
    scan(lab, sim.CAMERA, at=START + 60, name="run-2", tell=False)
    assert look()["run"]["id"] == "run-2"


def test_the_router_moves_to_another_channel(tmp_path):
    lab = lab_with(tmp_path, ears=False).run(900, step=30)
    assert lab.view("rollcall")["level"] == "good"
    lab.air.scene("move_channel", 11)
    lab.home = home(11)
    lab.run(HOUR, step=30)
    v = lab.view("rollcall")
    assert (v["state"], v["headline"], v["level"], v["heard"]) == (
        "unavailable", "Other Wi-Fi channel", "note", None)
    assert v["why"] == "The board listens on channel 6, your network is on channel 11."
    part = lab.engine.parts["rollcall"]
    before = len(part.air.listened), part.air.listened[-1][1]
    lab.run(300, step=30)
    assert (len(part.air.listened), part.air.listened[-1][1]) == before      # nothing is fed


def test_what_the_board_hears_counts_more_than_a_channel_in_a_list(tmp_path):
    lab = lab_with(tmp_path)
    point = replace(lab.home.points[sim.ROUTER], channel=1)                  # an old note
    lab.home = replace(lab.home, points={sim.ROUTER: point}, link=None)
    lab.run(900, step=30)
    assert lab.view("rollcall")["source"] == "live"


def test_lost_lines_and_a_restart_of_the_board_change_no_list(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True)
    lab.air.radios[sim.CAMERA].rate = 1 / 420                                # every 7 minutes
    lab.run(HOUR, step=30)
    scan(lab, sim.LAMP, at=START + HOUR, took=300)
    lab.run(HOUR, step=30)
    before = lists(lab.view("rollcall"))
    assert before["missing"] == ["lamp"] and before["heard"] == 5
    for minute in range(60):
        lab.board.loses = minute % 2
        if minute == 20:
            lab.board.restart()
        step = .5 if minute == 20 else 15
        for _ in range(int(60 / step)):
            lab.run(step, step=step)
            assert lists(lab.view("rollcall")) == before, minute


def test_after_a_restart_of_the_dashboard(tmp_path):
    record = {"answered": 4, "heard": 5, "both": 4, "unheard": 0, "missing_n": 1,
              "missing": [LAMP_ROW], "silent": [sim.LAMP],
              "listened": {"seconds": 9, "by": "adapter"}}
    for told in (record, None):
        lab = Lab(tmp_path / str(bool(told)), RollcallPart, addition=True).run(900, step=30)
        scan(lab, sim.LAMP, at=START + 900, took=300, record=told)
        lab.run(900, step=30)
        assert names(lab.view("rollcall")) == ["lamp"]
        lab.restart_engine()
        lab.run(120, step=30)
        v = lab.view("rollcall")
        assert (v["source"], names(v)) == ("scan", ["lamp"])
        lab.run(780, step=30)
        v = lab.view("rollcall")
        # Without a record nobody knows whether it was here then: it is counted, not blamed.
        assert (v["source"], names(v), v["since_run"]) == (
            ("live", ["lamp"], 0) if told else ("live", [], 1))


def test_somebody_sets_the_clock(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True).run(900, step=30)
    scan(lab, sim.LAMP, at=START + 900, took=300)
    lab.run(1800, step=30)
    before = lists(lab.view("rollcall"))
    assert before["missing"] == ["lamp"]
    for jump in (3 * 86400, -3 * 86400, -7200, 7200):
        lab.set_clock(jump)
        lab.run(90, step=30)
        assert lists(lab.view("rollcall")) == before, jump
        assert lab.view("rollcall")["missing"][0]["now"]


def test_a_clock_that_was_wrong_since_the_start_moves_no_scan(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True)
    scan(lab, sim.LAMP, at=START + 86400)                  # of yesterday, says the right clock
    lab.run(1200, step=30)
    lab.set_clock(2 * 86400)
    lab.run(60, step=30)
    assert lab.engine.parts["rollcall"].census.moved == 0
    v = lab.view("rollcall")
    assert v["since_run"] == 1 and v["run"]["at"] == START + 86400


def test_a_crowd_of_invented_devices(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    lines(lab, 900, *own_radios(lab))
    scan(lab, sim.LAMP, at=START + 900, took=60)
    lines(lab, 300, *own_radios(lab))
    invented = [station(f"00:00:5F:00:{i >> 8:02X}:{i & 255:02X}") for i in range(1000)]
    lines(lab, 900, *invented, *own_radios(lab))
    part, v = lab.engine.parts["rollcall"], lab.view("rollcall")
    assert len(part.air.stations) == rollcall_match.STATIONS_MAX
    assert (names(v), v["both"], v["since_run"]) == (
        ["lamp"], 4, rollcall_match.STATIONS_MAX - 4)
    scan(lab, sim.LAMP, name="run-2", at=lab.time, took=60)           # now they are here as well
    lines(lab, 900, *invented, *own_radios(lab))
    v = lab.view("rollcall")
    assert (v["headline"], v["level"]) == ("252 unknown devices heard", "warn")
    assert names(v) == ["lamp"] and len(v["unknown"]["list"]) == 5         # not lost among them
    assert v["unknown"]["n"] == rollcall_match.STATIONS_MAX - 4


def test_a_name_from_the_address_book_is_only_text(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    lab.known = replace(lab.known, devices=tuple(
        replace(d, name='"><b>x</b>' + "y" * 40) if d.mac == sim.LAMP else d
        for d in lab.known.devices))
    lines(lab, 900, *own_radios(lab))
    scan(lab, sim.LAMP, at=START + 900, took=60)
    lines(lab, 900, *own_radios(lab))
    assert names(lab.view("rollcall")) == ['"><b>x</b>' + "y" * 40]


def test_a_stranger_with_a_wrong_password_is_never_listed(tmp_path):
    lab = lab_with(tmp_path)
    lab.air.scene("wrong_password")
    lab.run(1800, step=30)
    v = lab.view("rollcall")
    assert v["heard"] == 5 and v["unknown"]["n"] == 0 and v["since_run"] == 0
    assert sim.UNINVITED not in lab.engine.parts["rollcall"].air.stations


def test_an_unknown_device_that_was_here_when_the_scan_asked(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr("core.radio.part_rollcall.maker_for",
                        lambda mac, config: asked.append(mac) or "Espressif Inc.")
    lab = Lab(tmp_path, RollcallPart, addition=True)
    lab.air.scene("stranger")
    lab.air.radios[sim.STRANGER].rssi = -58
    lab.air.scene("guest_phone")
    lab.run(900, step=30)
    scan(lab, at=START + 900, took=300)
    lab.run(1200, step=30)
    v = lab.view("rollcall")
    assert (v["headline"], v["level"], v["private"]) == ("1 unknown device heard", "warn", 1)
    assert v["unknown"] == {"n": 1, "proven": True, "list": [
        {"mac": sim.STRANGER, "maker": "Espressif", "signal": "strong", "band": "2.4"}]}
    assert asked == [sim.STRANGER]                         # once, and never on the engine's turn


class Guard(Part):
    key, title = "guard", "Radio guard"
    state, mode = "ok", "full"

    def view(self, now):
        return {"state": self.state, "mode": self.mode, "headline": "x"}


def test_what_the_guard_reports_already_is_only_a_note(tmp_path):
    lab = Lab(tmp_path, Guard, RollcallPart, addition=True)
    lab.air.scene("stranger")
    lab.run(900, step=30)
    scan(lab, at=START + 900, took=300)
    lab.run(1200, step=30)
    v = lab.view("rollcall")
    assert (v["headline"], v["level"], v["unknown"]["list"]) == (
        "5 of 6 we heard answered", "none", [])
    assert "1 unknown device: see Radio guard." in v["notes"]
    lab.engine.parts["guard"].mode = "basic"               # it cannot see devices then
    lab.run(3)
    assert lab.view("rollcall")["headline"] == "1 unknown device heard"


# --- is that still true? ------------------------------------------------------------------
def test_green_ends_when_the_own_wifi_is_not_heard_any_more(tmp_path):
    lab = lab_with(tmp_path, ears=False).run(1200, step=30)
    assert lab.view("rollcall")["level"] == "good"
    lab.air.scene("router_off")
    lab.run(HOUR, step=30)
    v = lab.view("rollcall")
    assert (v["level"], v["why"]) == ("none", "Your router has not been heard for a while. So it "
                                              "is not known who is here now.")
    for r in lab.air.radios.values():                      # it is back, but none of the devices
        r.on = r.bssid != sim.ROUTER
    lines(lab, 300)
    v = lab.view("rollcall")
    assert v["level"] == "none" and v["why"].startswith("No device of yours has been heard")


def test_the_router_alone_is_not_everybody(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    scan(lab, ears=False)
    lines(lab, 1200)
    v = lab.view("rollcall")
    assert (v["headline"], v["level"], v["heard"]) == ("Only your router was heard", "none", 1)


def record_of_unknown(*macs, **more):
    return {"answered": 5, "heard": 5 + len(macs), "both": 5, "unheard": 0, "silent": [*macs],
            "unknown": {"n": len(macs), "proven": True, "list": [
                {"mac": m, "maker": "", "signal": "fair"} for m in macs[:5]]},
            "listened": {"seconds": 900, "by": "board"}, **more}


@pytest.mark.parametrize("guarded", [False, True])
def test_an_unknown_device_stays_one_after_a_restart(tmp_path, guarded):
    lab, record = Lab(tmp_path, RollcallPart), record_of_unknown(sim.STRANGER)
    if guarded:                                            # then the record lists nobody
        record["unknown"]["list"] = []
    scan(lab, at=START - HOUR, took=300, ears=False, record=record)
    lines(lab, 900, *own_radios(lab), station(sim.STRANGER))
    v = lab.view("rollcall")
    assert (v["headline"], v["level"], v["since_run"]) == ("1 unknown device heard", "warn", 0)


def test_old_news_says_its_age_first(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=False)
    scan(lab, at=START - 30 * 86400, record=record_of_unknown(sim.STRANGER))
    v = lab.run(120).view("rollcall")
    assert (v["headline"], v["level"]) == ("The scan is 29 days old", "note")


@pytest.mark.parametrize("told", [True, False])
@pytest.mark.parametrize("addition", [True, False])
def test_the_first_scan_calls_nobody_a_stranger(tmp_path, told, addition):
    """The box has just been carried here: whoever slept is not known yet."""
    lab = Lab(tmp_path, RollcallPart, addition=addition)
    at = START - HOUR
    lab.known = replace(lab.known, devices=tuple(
        replace(d, first_seen=at) for d in lab.known.devices if d.mac != sim.LAMP))
    record = {**record_of_unknown(), "heard": 5, "both": 4, "answered": 4, "unmet": 1,
              "first": True, "silent": [sim.LAMP]}
    run = scan(lab, at=at, record=record if told else None)
    run["assets"].append({"ip": sim.LAMP, "mac": sim.LAMP, "kind": "wifi_client", "signal": "-70",
                          "extra": {"bssid": sim.ROUTER, "observed_by": "airodump-ng"}})
    (lab.config.results_dir / "run-1.json").write_text(json.dumps(run))
    lab.run(30)
    if addition:
        lines(lab, 900, *own_radios(lab), station(sim.LAMP))
    v = lab.view("rollcall")
    assert v["source"] == ("live" if addition else "scan") and v["unknown"]["n"] == 0
    if told or not addition:
        assert (v["unmet"], v["headline"], v["level"]) == (1, "1 heard, no\u00a0answer", "note")
        assert "1 did not answer. This was the first scan here, so it is not known yet." \
            in v["notes"]


@pytest.mark.parametrize("addition, told", [(True, True), (False, True), (False, False)])
def test_who_has_answered_a_later_scan_leaves_the_list(tmp_path, addition, told):
    """"Scan this device" was pressed, and there the lamp answered."""
    lab = Lab(tmp_path, RollcallPart, addition=addition)
    scan(lab, sim.LAMP, record={
        "answered": 4, "heard": 5, "both": 4, "unheard": 0, "missing_n": 1,
        "missing": [LAMP_ROW], "silent": [sim.LAMP],
        "listened": {"seconds": 9, "by": "adapter"}} if told else None)
    lab.run(30)
    if addition:
        lines(lab, 900, *own_radios(lab))
    assert names(lab.view("rollcall")) == ["lamp"]
    lab.known = replace(lab.known, devices=tuple(
        replace(d, answered=True, last_seen=START - 1800) if d.mac == sim.LAMP else d
        for d in lab.known.devices))
    lab.engine._due["facts"] = 0
    lab.run(90, step=30)
    v = lab.view("rollcall")
    assert (v["missing_n"], v["later_scan"], v["heard"]) == (0, 1, 5)
    assert v["headline"] == "4 of 5 we heard answered"
    assert "1 has answered a later scan." in v["notes"]


def test_a_record_shows_the_names_of_today_and_who_was_found_after_it(tmp_path):
    camera = {**LAMP_ROW, "mac": sim.CAMERA, "key": sim.CAMERA.lower(), "name": "camera"}
    record = {"answered": 3, "heard": 5, "both": 3, "unheard": 0, "missing_n": 2,
              "missing": [camera, LAMP_ROW], "listened": {"seconds": 9, "by": "adapter"}}
    lab = Lab(tmp_path, RollcallPart, addition=False)
    lab.known = replace(lab.known, devices=tuple(
        replace(d, name="desk lamp") if d.mac == sim.LAMP else d for d in lab.known.devices))
    scan(lab, sim.LAMP, record=record)                     # the camera is a host of that scan
    v = lab.run(60).view("rollcall")
    assert names(v) == ["desk lamp"] and (v["answered"], v["both"]) == (4, 4)


def test_a_little_while_of_listening_says_so_under_the_old_result(tmp_path):
    v = lab_with(tmp_path, sim.LAMP).run(120, step=30).view("rollcall")
    assert (v["source"], v["why"]) == ("scan", "The board has listened for less than 10 minutes. "
                                               "So it is not known who is here now.")


def test_absurd_times_in_a_file_break_nothing(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    run = scan(lab, sim.LAMP)
    for step in run["stats"]["steps"]:
        step["seconds"] = 1e308
    (lab.config.results_dir / "run-1.json").write_text(json.dumps(run))
    assert lab.run(120, step=30).view("rollcall")["state"] == "ok"


# --------------------------------------------------------------------------- #
# without it: what the last scan has heard
# --------------------------------------------------------------------------- #
def test_todays_board_shows_the_record_of_the_last_scan(tmp_path):
    record = {"state": "ok", "answered": 24, "heard": 15, "both": 14, "unheard": 10,
              "only_spoken": 6, "missing_n": 1, "missing": [{**LAMP_ROW, "guess": "weak"}],
              "listened": {"seconds": 69, "by": "adapter"}, "headline": "old", "why": "old"}
    lab = lab_with(tmp_path, sim.LAMP, addition=False, record=record).run(60)
    v = lab.view("rollcall")
    assert (v["state"], v["source"], v["headline"], v["level"]) == (
        "ok", "scan", "1 heard, no\u00a0answer", "note")
    assert v["why"] == "Needs the radio addition on the board to say who is here now."
    assert (v["answered"], v["heard"], v["at"], names(v)) == (24, 15, START - 3000, ["lamp"])
    lab.time, lab.steady = lab.time + 9 * 86400, lab.steady + 9 * 86400
    lab.run(10)
    assert lab.view("rollcall")["headline"] == "The scan is 9 days old"


def test_an_older_scan_without_a_record_is_read_from_its_file(tmp_path):
    lab = lab_with(tmp_path, sim.LAMP, addition=False).run(60)
    v = lab.view("rollcall")
    assert (v["state"], v["source"], names(v), v["answered"], v["heard"]) == (
        "ok", "scan", ["lamp"], 4, 5)
    assert v["listened"] == {"seconds": 10, "by": "adapter"}
    assert v["missing"][0]["now"] is False


@pytest.mark.parametrize("trouble, state, headline, level", [
    ({}, "not_installed", "Addition not installed", "none"),
    ({"plugged": False}, "unavailable", "No sensor board", "warn")])
def test_a_scan_without_ears_and_no_live_ear(tmp_path, trouble, state, headline, level):
    lab = lab_with(tmp_path, addition=False, ears=False)
    for name, value in trouble.items():
        setattr(lab, name, value)
    lab.run(60)
    v = lab.view("rollcall")
    assert (v["state"], v["headline"], v["level"]) == (state, headline, level)
    assert [v[k] for k in ("answered", "heard", "both", "unheard", "run")] == [None] * 5


def test_no_scan_and_nothing_read_yet(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    lab.known, lab.home = Known(), Home()
    lab.engine.known, lab.engine.home = lab.known, lab.home
    lab.run(2)
    assert lab.view("rollcall")["headline"] == "Reading"
    lab.known = Known(ready=True)
    lab.home = home()
    lab.engine._due["facts"] = 0
    lab.run(2)
    v = lab.view("rollcall")
    assert (v["state"], v["headline"], v["level"], v["why"]) == (
        "waiting", "Not called yet", "none",
        "A roll call listens to your Wi-Fi and asks who is here.")
    assert not lab.ask("rollcall", "refresh").ok


def test_the_guard_is_switched_off_and_the_own_wifi_is_not_known(tmp_path):
    lab = lab_with(tmp_path, ears=False).run(900, step=30)
    settings.save(lab.config, guard=False)
    lab.run(10)
    v = lab.view("rollcall")
    assert (v["state"], v["why"]) == ("off", "Listening all day is switched off in the settings.")
    settings.save(lab.config, guard=True)
    lab.run(40)
    assert lab.view("rollcall")["source"] == "live"
    lab.home = replace(home(), points={}, link=None)
    lab.engine._due["facts"] = 0
    lab.run(2)
    assert lab.view("rollcall")["headline"] == "Your Wi-Fi is not known"


def test_a_board_that_sends_no_lists_any_more_is_not_listening(tmp_path):
    lab = lab_with(tmp_path, ears=False).run(900, step=30)
    lab.board.loses = 1000
    lab.run(180, step=30)
    v = lab.view("rollcall")
    assert (v["state"], v["why"]) == ("waiting", "The board is not listening at the moment.")


@pytest.mark.parametrize("damage", ["", '{"run_id": "run-2", "assets": [', "[1, 2]", None])
def test_a_scan_that_cannot_be_read_changes_nothing(tmp_path, damage):
    lab = lab_with(tmp_path, sim.LAMP, addition=False).run(60)
    before = lab.view("rollcall")
    scan(lab, name="run-2", at=START - 1000)
    path = lab.config.results_dir / "run-2.json"
    path.unlink()
    if damage is not None:
        path.write_text(damage)
    lab.run(90)
    assert lab.view("rollcall") == before and before["run"]["id"] == "run-1"
    lab.restart_engine()
    lab.run(5)
    v = lab.view("rollcall")
    assert (v["state"], v["headline"]) == ("unavailable", "Scan not readable")
    scan(lab, sim.CAMERA, name="run-2", at=START - 1000)                 # it is there after all
    assert lab.ask("rollcall", "refresh").ok
    lab.run(5)
    assert names(lab.view("rollcall")) == ["camera"]


def test_a_name_that_is_no_file_name(tmp_path):
    lab = lab_with(tmp_path, addition=False)
    lab.known = replace(lab.known, census={"id": "../../etc/x", "at": START, "end": START})
    lab.run(5)
    assert lab.view("rollcall")["state"] == "unavailable"


# --------------------------------------------------------------------------- #
# asking the part
# --------------------------------------------------------------------------- #
def test_refresh_reads_once_and_asks_no_device(tmp_path, monkeypatch):
    def never(*args, **more):
        raise AssertionError("the live side asks nobody")
    monkeypatch.setattr(core.hostdisc, "Campaign", never)
    lab = lab_with(tmp_path, sim.LAMP).run(30)
    monkeypatch.setattr(lab.engine, "ping", never)
    monkeypatch.setattr(lab.engine, "need", never)
    lab.hold = {"rollcall-run"}
    answers = [lab.ask("rollcall", "refresh") for _ in range(20)]
    answers.append(lab.ask("rollcall", "refresh", ip="192.0.2.9"))
    assert {(a.ok, a.words) for a in answers} == {(True, "The scan is being read again.")}
    assert list(lab.held) == ["rollcall-run"]
    before = lists(lab.view("rollcall"))
    scan(lab, sim.LAMP, sim.CAMERA)
    lab.finish("rollcall-run")
    lab.run(2)
    assert before["missing"] == ["lamp"] and names(lab.view("rollcall")) == ["camera", "lamp"]
    assert not lab.ask("rollcall", "ask_them").ok


def test_a_scan_asks_who_was_heard(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True).run(300, step=30)
    asked = [[START + 200, START + 290]]
    early = lab.ask("rollcall", "heard", asked=asked)
    assert (early.ok, early.words) == (False, "After 10 minutes it says who is here.")
    lab.air.scene("wrong_password")
    lab.run(900, step=30)
    a = lab.ask("rollcall", "heard", asked=asked)
    assert a.ok and a.data["more"] is False and a.data["seconds"] == pytest.approx(1000, abs=60)
    rows = from_rows(json.loads(json.dumps(a.data["rows"])))
    assert {(r.mac, r.then) for r in rows} == {(m, "here") for m in (
        sim.ROUTER, sim.PI, sim.PHONE, sim.LAMP, sim.CAMERA, sim.LAPTOP)}
    assert all(r.itself and r.ears == ("board",) for r in rows)


@pytest.mark.parametrize("asked", [
    None, [], {}, "now", [1, 2], [[1]], [[2, 1]], [[1, 2, 3]], [["1", 2]], [[1, None]],
    [[True, 2]], [[float("nan"), 2]], [[1, 2]] * 5])
def test_a_damaged_request_is_refused(tmp_path, asked):
    lab = lab_with(tmp_path).run(5)
    answer = lab.ask("rollcall", "heard", asked=asked)
    assert (answer.ok, answer.words) == (False, "That request was damaged.")


def test_nobody_is_heard_when_the_board_has_no_addition(tmp_path):
    lab = lab_with(tmp_path, addition=False).run(60)
    answer = lab.ask("rollcall", "heard", asked=[[START, START + 1]])
    assert (answer.ok, answer.words) == (False, "Needs the radio addition on the board.")


# --------------------------------------------------------------------------- #
# day and night
# --------------------------------------------------------------------------- #
def test_it_compares_once_a_minute_and_with_a_book_not_a_search(tmp_path, monkeypatch):
    calls = []
    real = rollcall_match.same_device
    monkeypatch.setattr(rollcall_match, "same_device",
                        lambda *a, **k: calls.append(a) or real(*a, **k))
    lab = lab_with(tmp_path)
    many = tuple(replace(lab.known.devices[1], mac=(m := f"00:00:5F:00:{i >> 8:02X}:{i & 255:02X}"),
                         key=m.lower(), ip=f"192.0.2.{i % 250}", name=f"device {i}")
                 for i in range(300))
    lab.known = replace(lab.known, devices=lab.known.devices + many)
    heard = [*own_radios(lab)[:204]]
    lines(lab, 900, *heard)
    calls.clear()
    lines(lab, 3000, *heard)                               # 100 lists of the board
    assert lab.view("rollcall")["heard"] == 205 and len(calls) < 1000
    part = lab.engine.parts["rollcall"]
    assert part.view(lab.time) is part.view(lab.time + 1)


def test_days_of_comings_and_goings_leave_no_diary(tmp_path):
    lab = Lab(tmp_path, RollcallPart)
    everybody = own_radios(lab)
    lines(lab, 1200, *everybody, step=120)
    scan(lab, sim.PHONE, at=START + 1200, took=300)
    for _day in range(2):
        for here in (everybody, [s for s in everybody if s["mac"] != sim.PHONE]):
            lines(lab, 12 * HOUR, *here, step=120)
            v = lab.view("rollcall")
            assert v["source"] == "live" and v["answered"] == 4
            assert not {"last", "first"} & set(json.dumps(v).replace('"', " ").split())
    assert history.events(lab.config, part="rollcall") == []
    folder = lab.config.root / "data" / "state" / "radio"
    assert not [p for p in folder.rglob("*rollcall*")]
    for path in folder.glob("*.json*"):
        assert sim.PHONE not in path.read_text().upper(), path.name


def test_an_odd_line_harms_nothing(tmp_path):
    lab = lab_with(tmp_path).run(30)
    for junk in ({"stations": 5}, {"stations": [{"mac": sim.LAMP, "bssid": sim.ROUTER,
                                                 "n": 1e30, "ago": -4, "d": "x"}] * 99},
                 {"part": 7, "of": 0, "more": "x"}, {}):
        lab.engine._waiting.append((lab.time + 1e9, {"t": "wifi_roster", **junk}))
        lab.run(1)
    lab.run(900, step=30)
    assert lab.view("rollcall")["headline"] == "All 5 we heard answered"


# --------------------------------------------------------------------------- both ears
def far_away(lab, *macs, bssid=HIGH):
    """These use the router's radio on 5 GHz from now on."""
    for mac in macs:
        lab.air.radios[mac].channel, lab.air.radios[mac].bssid = 36, bssid


def test_who_is_on_5_ghz_was_heard_as_well(tmp_path):
    lab = lab_with(tmp_path, sim.LAPTOP, ears=False)
    far_away(lab, sim.CAMERA, sim.LAPTOP)
    lab.run(900, step=5)
    low = lab.view("rollcall")
    assert low["bands"] == {"2.4": "listened", "5": "none"} and low["unheard"] == 1
    assert "on a cable or 5\u00a0GHz" in low["notes"][0] and low["listened"]["by"] == "board"
    lab.plug()
    lab.run(900, step=5)
    v = lab.view("rollcall")
    assert v["bands"] == {"2.4": "listened", "5": "listened"} and v["listened"]["by"] == "both"
    assert v["unheard"] == 0 and v["where"] == "a cable" and v["heard"] == low["heard"] + 2
    assert not v["missing"] and v["since_run"] == 1        # the stick was not there yet then
    band = {row["name"]: row["band"] for row in v["names"]["both"]}
    assert band["camera"] == "5" and band["lamp"] == "2.4" and not v["why"]


def test_who_changes_the_band_while_the_scan_asks_was_here(tmp_path):
    lab = Lab(tmp_path, RollcallPart, addition=True)
    lab.plug()
    lab.run(900, step=5)                                   # the scan begins now, and ...
    lab.air.radios[sim.PHONE].on = False
    lab.run(120, step=5)
    far_away(lab, sim.PHONE)                               # ... nobody hears it while it asks
    lab.air.radios[sim.PHONE].on = True
    scan(lab, sim.PHONE, at=lab.time - 90, took=100, ears=False)
    lab.run(700, step=5)
    [phone] = lab.view("rollcall")["missing"]
    assert phone["name"] == "Sam's phone" and phone["band"] == "5"
    assert not lab.view("rollcall")["since_run"]


def test_without_the_board_it_says_who_is_on_5_ghz(tmp_path):
    lab = lab_with(tmp_path, ears=False, addition=False)
    far_away(lab, sim.CAMERA)
    lab.plug()
    lab.plugged = False
    lab.run(1200, step=5)
    v = lab.view("rollcall")
    assert (v["state"], v["source"]) == ("ok", "live") and v["listened"]["by"] == "adapter"
    assert v["why"].endswith("So now only 5\u00a0GHz is heard.") and v["level"] != "good"
    assert [row["name"] for row in v["names"]["both"] if row["band"] == "5"][0] == "camera"
    assert v["where"] == "a cable or 2.4\u00a0GHz"


def test_a_scan_is_told_who_was_heard_on_both_bands(tmp_path):
    lab = lab_with(tmp_path, ears=False)
    far_away(lab, sim.CAMERA)
    lab.plug()
    lab.run(900, step=5)
    said = lab.ask("rollcall", "heard", asked=[[lab.time - 300, lab.time - 200]])
    assert said.ok and said.data["bands"] == {"2.4": "listened", "5": "listened"}
    heard = {h.mac: h for h in from_rows(said.data["rows"])}
    assert heard[sim.CAMERA].band == "5" and heard[sim.CAMERA].ears == ("adapter",)
    assert heard[sim.LAMP].band == "2.4" and {sim.ROUTER, HIGH} <= set(heard)
    assert heard[sim.CAMERA].then == "here"


def test_when_the_router_is_silent_on_one_band_it_says_so(tmp_path):
    lab = lab_with(tmp_path, ears=False)
    lab.plug()
    lab.run(900, step=5)
    assert not lab.view("rollcall")["why"]
    lab.air.radios[sim.ROUTER].on = False
    lab.run(1200, step=5)
    assert "not been heard on 2.4\u00a0GHz" in lab.view("rollcall")["why"]


def test_without_the_stick_the_words_are_those_of_today(tmp_path):
    lab = lab_with(tmp_path, ears=False)
    lab.plug()
    lab.unplug()
    lab.run(900, step=5)
    v = lab.view("rollcall")
    assert v["listened"]["by"] == "board" and v["where"] == "a cable or 5\u00a0GHz"
