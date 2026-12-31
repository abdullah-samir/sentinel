# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the radio guard tells a scan about the time since the one before."""
import json
from datetime import datetime, timezone

import pytest

from core import esp_link
from core.config import Config
from core.radio import client, files, guard_run, guard_store, history, known, settings
from core.radio.guard_rules import LEARN_S

NOW, HOUR, DAY = 1_800_000_000.0, 3600.0, 86400.0
OWN, STRANGER, OTHER = "00:00:5E:00:53:01", "00:00:5E:00:53:99", "00:00:5E:00:53:98"


@pytest.fixture
def box(tmp_path, monkeypatch):
    """An installation without a dashboard, a router or saved scans."""
    monkeypatch.setattr(known, "_router", lambda: ("", ""))
    monkeypatch.setattr(guard_run, "maker_for", lambda mac, config: "Example Corp.")
    config = Config(root=tmp_path)
    config.results_dir.mkdir(parents=True, exist_ok=True)
    return config


def new(first, joined=True):
    return {"first": first, "joined": joined, "ssid": "Lab-WiFi"}


def write(config, **kept):
    files.write_json(files.folder(config) / "guard.json", guard_store.Kept(**{
        "begun": NOW - 20 * DAY, "learned": {OWN: LEARN_S}, "alive": NOW, **kept}).dump(),
        durable=True)


def scan(config, at, end, **radio):
    """A finished scan with these records."""
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()   # noqa: E731
    run = {"run_id": f"run-{at:.0f}", "workflow": "test", "started_at": iso(at),
           "finished_at": iso(end),
           "findings": [], "assets": [], "stats": {"radio": radio}}
    (config.results_dir / f"run-{at:.0f}.json").write_text(json.dumps(run))


def running(monkeypatch, **views):
    parts = {k: {"state": "ok", "why": "", "headline": "x", "level": "good", **v}
             for k, v in views.items()}
    monkeypatch.setattr(guard_run.client, "live", lambda config: client.Live(
        True, "", NOW, parts=parts))


VIEW = {"mode": "full", "begun": NOW - 20 * DAY, "channel": 6, "net": "Lab-WiFi", "gaps": [],
        "devices_now": 17, "hidden_now": 2, "neighbours_now": 40, "learned_h": None,
        "devices": [{"mac": OWN, "now": True}, {"mac": OTHER, "now": False}]}


def test_nothing_was_ever_heard(box):
    assert guard_run.since_last(box, NOW) is None and not guard_run.has_run(box)
    files.write_json(files.folder(box) / "guard.json", {"v": 9, "begun": 1}, durable=True)
    assert guard_run.since_last(box, NOW) is None and not guard_run.has_run(box)


def test_from_the_scan_before_to_this_one(box, monkeypatch):
    running(monkeypatch, guard={**VIEW, "gaps": [
        {"from": NOW - 2 * HOUR, "to": NOW - HOUR, "why": "silent", "words": "x"},
        {"from": NOW - 30 * HOUR, "to": NOW - 9 * HOUR, "why": "pi", "words": "y"}]})
    write(box, new={STRANGER: new(NOW - 3 * HOUR), OTHER: new(NOW - 11 * HOUR)})
    scan(box, NOW - 10 * HOUR - 60, NOW - 9 * HOUR, guard={"until": NOW - 10 * HOUR})
    scan(box, NOW - 5 * HOUR, NOW - 4 * HOUR)                    # one without the guard
    rec = guard_run.since_last(box, NOW)
    assert (rec["since"], rec["until"], rec["first"], rec["cut"]) == (
        NOW - 10 * HOUR, NOW, False, False)
    assert rec["window_s"] == 10 * HOUR and rec["heard_s"] == 8 * HOUR and rec["deaf_s"] == HOUR
    assert [(g["why"], g["to"] - g["from"]) for g in rec["gaps"]] == [
        ("silent", HOUR), ("pi", HOUR)]
    assert rec["gaps"][0]["words"] == "The board was silent: cable or power."
    assert [n["mac"] for n in rec["new"]] == [STRANGER] and rec["new_n"] == 1
    assert rec["new"][0]["maker"] == "Example" and "ip" not in rec["new"][0]
    assert rec["counts"] == {"now": 17, "hidden": 2, "others": 40} and rec["attacks"] is None
    assert [d["mac"] for d in rec["devices"]] == [OWN]
    assert (rec["headline"], rec["level"], rec["state"]) == ("1 unknown device", "warn", "ok")
    assert guard_run.headline({**rec, "new_n": 0}) == ("Listened 8 of 10 hours", "good")
    assert guard_run.headline({**rec, "new_n": 0, "counts": {"now": 0}})[1] == "note"
    assert guard_run.headline({"heard_s": 10740, "window_s": 10800})[0] == (
        "Listened 179 of 180 minutes")
    assert guard_run.headline({"heard_s": 38, "window_s": 44})[0] == "Listened 38 of 44 seconds"
    for unable in ({"mode": "basic"}, {"learning": True}):       # nobody could call one new
        assert guard_run.headline({**rec, "new_n": 0, **unable})[1] == "note"
    scan(box, NOW, NOW + HOUR, guard=rec)                        # the next one begins there
    assert guard_run.since_last(box, NOW + 2 * HOUR)["new_n"] == 0


def test_without_a_dashboard_the_file_tells_it_up_to_its_end(box):
    write(box, alive=NOW - 3 * HOUR, new={STRANGER: new(NOW - 5 * HOUR)}, gaps=[
        {"from": NOW - 8 * HOUR, "to": NOW - 7 * HOUR, "why": "closed"}])
    scan(box, NOW - 11 * HOUR, NOW - 10 * HOUR, guard={"until": NOW - 10 * HOUR})
    rec = guard_run.since_last(box, NOW)
    assert not rec["live"] and rec["counts"] is None and rec["devices"] == []
    assert [g["why"] for g in rec["gaps"]] == ["engine", "closed"]
    assert rec["heard_s"] == 6 * HOUR and rec["new_n"] == 1 and rec["mode"] == "full"
    # The power went away: the board's record is newer than the last proper end.
    spool = esp_link.link_dir(box) / "frames.jsonl"
    spool.parent.mkdir(parents=True)
    spool.write_text(json.dumps({"at": NOW - HOUR, "seq": 5, "frame": {"t": "heartbeat"}}) + "\n")
    assert guard_run.since_last(box, NOW)["heard_s"] == 8 * HOUR
    # The clock was ahead when a line came: this must not count as listened until now.
    spool.write_text(json.dumps({"at": NOW + 90, "seq": 5, "frame": {"t": "heartbeat"}}) + "\n")
    assert guard_run.since_last(box, NOW)["heard_s"] == 6 * HOUR


def test_only_the_kept_days_and_the_first_time(box, monkeypatch):
    running(monkeypatch, guard=VIEW)
    write(box)
    rec = guard_run.since_last(box, NOW)
    assert rec["first"] and rec["cut"] and rec["since"] == NOW - 7 * DAY
    assert rec["headline"] == "Listened 168 of 168 hours"
    settings.save(box, keep_days=30)
    rec = guard_run.since_last(box, NOW)
    assert rec["first"] and not rec["cut"] and rec["since"] == VIEW["begun"]
    scan(box, NOW - 25 * DAY, NOW - 25 * DAY + 60, guard={"until": NOW - 25 * DAY})
    rec = guard_run.since_last(box, NOW)                         # its file was lost meanwhile
    assert rec["gaps"][0]["why"] == "other" and rec["heard_s"] == 20 * DAY


def attack(config, at, first=None, last=None, **data):
    history.add_event(config, at, "proof", "attack", "bad", "Somebody ...", "", {
        "source": OWN, "first": first or at, "last": last, "signs": ["Another strength."], **data})


def test_an_attack_is_told_once(box, monkeypatch):
    write(box)
    running(monkeypatch, guard=VIEW, proof={"state": "ok"})
    scan(box, NOW - 10 * HOUR, NOW - 9 * HOUR, guard={"until": NOW - 10 * HOUR},
         proof={"state": "ok"})
    assert guard_run.since_last(box, NOW)["attacks"] == []       # judged, and none
    attack(box, NOW - 12 * HOUR)                                 # before the scan before
    attack(box, NOW - 9.5 * HOUR)                                # that scan told it
    attack(box, NOW - 2 * HOUR, signs=["a" * 500, 5, "", "b"], source="<b>")
    attack(box, NOW - HOUR, first=NOW - 1.1 * HOUR, last=NOW - .9 * HOUR)
    history.add_event(box, NOW - HOUR, "proof", "router_gone", "warn", "x")
    rec = guard_run.since_last(box, NOW)
    assert [a["first"] for a in rec["attacks"]] == [round(NOW - 1.1 * HOUR), NOW - 2 * HOUR]
    assert rec["attacks"][0] == {"source": OWN, "first": round(NOW - 1.1 * HOUR),
                                 "last": round(NOW - .9 * HOUR), "signs": ["Another strength."],
                                 "band": "2.4"}
    assert rec["attacks"][1]["source"] == "" and rec["attacks"][1]["signs"] == ["a" * 160, "b"]
    assert (rec["headline"], rec["level"]) == ("2 attacks on your Wi-Fi", "bad")
    running(monkeypatch, guard=VIEW)                             # nobody judges now, but did then
    assert len(guard_run.since_last(box, NOW)["attacks"]) == 2


def test_today_s_firmware_counts_hours(box, monkeypatch):
    write(box, learned={})
    running(monkeypatch, guard={**VIEW, "mode": "basic", "why": "Needs it.", "devices_now": None,
                                "devices": [], "learned_h": 0}, proof={"state": "ok"})
    scan(box, NOW - 11 * HOUR, NOW - 10 * HOUR, guard={"until": NOW - 10 * HOUR})
    rec = guard_run.since_last(box, NOW)
    assert rec["mode"] == "basic" and rec["counts"] is None and rec["attacks"] is None
    assert rec["why"] == "Needs it." and rec["headline"] == "Listened 10 of 10 hours"
    assert rec["learning"] is False


def test_a_board_that_is_pulled_at_the_moment_had_the_addition(box, monkeypatch):
    write(box)
    running(monkeypatch, guard={
        **VIEW, "state": "unavailable", "mode": "basic", "why": "Plug it in.", "devices": [],
        "devices_now": None, "gaps": [{"from": NOW - 20 * DAY, "to": None, "why": "closed"}]})
    rec = guard_run.since_last(box, NOW)
    assert rec["mode"] == "full" and rec["heard_s"] == 0 and rec["state"] == "unavailable"
    assert rec["why"] == "Plug it in." and rec["level"] == "none"


@pytest.mark.parametrize("record", [{}, {"until": "x"}, {"until": NOW + DAY}, {"until": -5}])
def test_an_odd_record_of_the_scan_before(box, monkeypatch, record):
    write(box)
    running(monkeypatch, guard=VIEW)
    scan(box, NOW - 11 * HOUR, NOW - 10 * HOUR, guard=record)
    rec = guard_run.since_last(box, NOW)
    assert rec["since"] <= rec["until"] and rec["headline"] and rec["window_s"] >= 0


def test_the_record_stays_small_and_nothing_raises(box, monkeypatch):
    gaps = [{"from": NOW - i * HOUR, "to": NOW - i * HOUR + 600, "why": "silent"}
            for i in range(1, 64)]
    write(box, gaps=gaps, new={f"00:00:5E:00:54:{i:02X}": new(NOW - i * 60) for i in range(1, 60)})
    for i in range(1, 20):
        attack(box, NOW - i * 900, signs=["s" * 160] * 4)
    rec = guard_run.since_last(box, NOW)
    rec.pop("devices")
    assert len(files.dumps(rec)) <= 4000 and rec["new_n"] == 59 and len(rec["new"]) == 10
    monkeypatch.setattr(guard_run.record, "newest", lambda *a: 1 / 0)
    assert guard_run.since_last(box, NOW) is None


def diary(config, since, until, mode):
    log = history._diary(config)
    for at in range(int(since), int(until), history.SLOT):
        log.add({"at": at, "heard_s": 600, "own_s": 600, "mode": mode})


def test_hours_in_which_nobody_could_tell_are_not_none(box, monkeypatch):
    write(box)
    running(monkeypatch, guard=VIEW, proof={"state": "ok"})
    scan(box, NOW - 11 * HOUR, NOW - 10 * HOUR, guard={"until": NOW - 10 * HOUR,
                                                       "learned_s": LEARN_S})
    diary(box, NOW - 10 * HOUR, NOW - HOUR, "basic")
    diary(box, NOW - HOUR, NOW, "full")
    rec = guard_run.since_last(box, NOW)
    assert rec["heard_s"] == 10 * HOUR and rec["noticed_s"] == HOUR and rec["attacks"] is None
    assert rec["level"] == "note"
    attack(box, NOW - 2 * HOUR)
    assert len(guard_run.since_last(box, NOW)["attacks"]) == 1
    scan(box, NOW - 1.5 * HOUR, NOW - 1.4 * HOUR, guard={"until": NOW - HOUR,
                                                       "learned_s": LEARN_S})
    rec = guard_run.since_last(box, NOW)
    assert rec["noticed_s"] is None and rec["attacks"] == []


def test_the_day_of_learning_is_not_a_day_without_new_devices(box, monkeypatch):
    write(box, begun=NOW - 30 * HOUR)
    running(monkeypatch, guard={**VIEW, "begun": NOW - 30 * HOUR}, proof={"state": "ok"})
    rec = guard_run.since_last(box, NOW)
    assert rec["noticed_s"] == 6 * HOUR and rec["attacks"] == []
    scan(box, NOW - 2 * HOUR, NOW - HOUR, guard={**rec, "until": NOW - 2 * HOUR})
    assert guard_run.since_last(box, NOW)["noticed_s"] is None


def test_many_at_once_is_a_lower_limit(box, monkeypatch):
    write(box, new={STRANGER: new(NOW - HOUR), OTHER: new(NOW - HOUR)})
    running(monkeypatch, guard=VIEW)
    history.add_event(box, NOW - HOUR, "guard", "new_crowd", "note", "x")
    assert guard_run.since_last(box, NOW)["headline"] == "At least 2 unknown devices"


def test_gaps_that_the_view_has_no_room_for_count_too(box, monkeypatch):
    write(box, gaps=[{"from": NOW - 9 * HOUR, "to": NOW - 7 * HOUR, "why": "silent"},
                     {"from": NOW - 2 * HOUR, "to": None, "why": "silent"}])
    running(monkeypatch, guard={**VIEW, "gaps": [
        {"from": NOW - 2 * HOUR, "to": NOW - HOUR, "why": "silent", "words": "x"}]})
    scan(box, NOW - 11 * HOUR, NOW - 10 * HOUR, guard={"until": NOW - 10 * HOUR})
    assert guard_run.since_last(box, NOW)["heard_s"] == 7 * HOUR


# --- 5 GHz ---------------------------------------------------------------------------------------
def ear5(config, **kept):
    files.write_json(files.folder(config) / "ear5.json", {
        "v": 1, "begun": NOW - 5 * DAY, "alive": NOW, "why": "", "boot": "", "gaps": [], **kept},
        durable=True)


def test_how_long_somebody_listened_on_5_ghz_stands_beside_it(box, monkeypatch):
    running(monkeypatch, guard={**VIEW, "far": {
        "begun": NOW - 6 * HOUR, "channel": 36, "gaps": [
            {"from": NOW - 2 * HOUR, "to": NOW - HOUR, "why": "scan", "words": "x"}]}})
    write(box)
    scan(box, NOW - 10 * HOUR, NOW - 10 * HOUR + 60, guard={"until": NOW - 10 * HOUR})
    rec = guard_run.since_last(box, NOW)
    assert rec["bands"] == {"2.4": "listened", "5": "listened"} and rec["heard_s"] == 10 * HOUR
    assert (rec["far"]["heard_s"], rec["far"]["channel"]) == (5 * HOUR, 36)
    assert [g["words"] for g in rec["far"]["gaps"]] == [
        "A scan used the stick.", "The stick for 5 GHz was not plugged in."]


def test_without_a_stick_the_record_says_so(box, monkeypatch):
    running(monkeypatch, guard=VIEW)
    write(box)
    rec = guard_run.since_last(box, NOW)
    assert rec["far"] is None and rec["bands"] == {"2.4": "listened", "5": "none"}


def test_the_stick_alone_is_a_guard_for_a_scan_too(box, monkeypatch):
    ear5(box, gaps=[{"from": NOW - 3 * HOUR, "to": NOW - 2 * HOUR, "why": "no_stick"}])
    assert guard_run.has_run(box)
    scan(box, NOW - 10 * HOUR, NOW - 10 * HOUR + 60, guard={"until": NOW - 10 * HOUR})
    rec = guard_run.since_last(box, NOW)
    assert rec["bands"] == {"2.4": "none", "5": "listened"} and rec["heard_s"] == 9 * HOUR
    running(monkeypatch, guard={**VIEW, "begun": None, "far": {
        "begun": NOW - 5 * DAY, "channel": 36, "gaps": []}})
    rec = guard_run.since_last(box, NOW)
    assert rec["mode"] == "full" and rec["counts"]["now"] == 17 and rec["heard_s"] == 9 * HOUR


def test_a_dashboard_that_ended_is_a_gap_on_5_ghz_too(box):
    ear5(box, alive=NOW - 4 * HOUR)
    write(box, alive=NOW - 4 * HOUR)
    scan(box, NOW - 10 * HOUR, NOW - 10 * HOUR + 60, guard={"until": NOW - 10 * HOUR})
    rec = guard_run.since_last(box, NOW)
    assert rec["heard_s"] == rec["far"]["heard_s"] == 6 * HOUR
    assert rec["far"]["gaps"][0]["why"] == "engine"
