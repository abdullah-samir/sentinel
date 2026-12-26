# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""`sentinel radio`: every feature with a full, an empty and a missing view, the exit status, and
that nothing from the air reaches the terminal as it is."""
import json

import pytest

from core import cli
from core.config import Config
from core.radio import KEYS, NAMES, client, shell
from core.radio.parts import Answer, complete

FULL = {
    "guard": ({"devices": [{"name": "hall lamp", "ip": "192.0.2.30", "now": True},
                           {"name": "camera", "now": False}],
               "gaps": [{"words": "The board was silent."}]},
              ["hall lamp", "The board was silent."]),
    "rollcall": ({"missing": [{"name": "plug", "why": "It may be asleep."}]}, ["plug: It may be"]),
    "proof": ({"incidents": [{"title": "Unclear alarm", "when": "14:02", "words": "x"}]},
              ["Unclear alarm: 14:02: x"]),
    "ears": ({"ears": [{"name": "Big antenna", "value": "97 of 100", "words": "Well."}]},
             ["Big antenna: 97 of 100: Well."]),
    "doors": ({"doors": [{"title": "hall lamp opened its own hotspot", "todo": "Unplug it."}]},
              ["hall lamp opened its own hotspot: Unplug it."]),
    "air": ({"labels": [{"name": "Wi-Fi", "about": "channel 6"}]}, ["Wi-Fi: channel 6"]),
    "jam": ({"signs": [{"text": "97% heard.", "usual": "Under 60% is unusual."}]}, ["97% heard."]),
    "reach": ({"last": {"spots": [{"label": "Garage", "word": "Weak", "strength": "-85 dBm"}]}},
              ["Garage: Weak: -85 dBm"]),
    "find": ({"candidates": [{"name": "x"}]}, []), "motion": ({}, [])}


@pytest.fixture
def box(tmp_path, monkeypatch):
    """box(parts, ...) -> what the engine shows; the root is a folder of the test."""
    config = Config(root=tmp_path)
    config.results_dir.mkdir(parents=True)
    monkeypatch.setenv("SENTINEL_ROOT", str(tmp_path))
    monkeypatch.setattr(cli, "_config", lambda: config)

    def shows(parts=None, *, fresh=True, talking=True, why=""):
        views = {k: complete({"state": "ok", "headline": "Fine", "level": "none"}, 1.0)
                 for k in KEYS}
        views.update({k: complete(v, 1.0) for k, v in (parts or {}).items()})
        monkeypatch.setattr(client, "live", lambda c, now=None: client.Live(
            fresh, why, 1.0, {"talking": talking}, parts=views if fresh else {}))
        return config
    return shows


def run(capsys, *words) -> tuple:
    args = cli.build_parser().parse_args(["radio", *words])
    status = args.func(args)
    out = capsys.readouterr()
    return status, out.out, out.err


def test_all_features_have_one_line_each(box, capsys):
    box({"jam": {"state": "ok", "headline": "Nothing noticed", "why": "Channel 6.",
                 "level": "none"}})
    status, out, _ = run(capsys)
    assert status == 0 and "Jamming alarm: Nothing noticed\n  Channel 6." in out
    assert [line.split(":")[0] for line in out.splitlines() if not line.startswith(" ")] \
        == list(NAMES.values())


@pytest.mark.parametrize("key", KEYS)
def test_a_feature_shows_its_rows(box, capsys, key):
    more, said = FULL[key]
    word = "alarms" if key == "proof" else key
    box({key: {"state": "ok", "headline": "H", "level": "none", **more}})
    status, out, _ = run(capsys, word)
    assert status == 0 and out.startswith(f"{NAMES[key]}: H")
    assert all(s in out for s in said) and "camera" not in out
    for odd in ({}, *({k: junk for k in more} for junk in (None, 7, [None, 3, {}]))):
        box({key: {"state": "ok", "headline": "H", "level": "none", **odd}})
        assert run(capsys, key)[0] == 0


@pytest.mark.parametrize("key, view, status", [
    ("jam", {"state": "ok", "level": "bad"}, 1), ("jam", {"state": "learning", "level": "none"}, 0),
    ("jam", {"state": "waiting", "level": "warn"}, 2),
    ("guard", {"state": "ok", "level": "warn"}, 1),
    ("doors", {"state": "off", "level": "none"}, 2),
    ("proof", {"state": "unavailable", "level": "warn"}, 2)])
def test_the_exit_status_of_one_feature(box, capsys, key, view, status):
    box({key: view})
    assert run(capsys, key)[0] == status


def test_without_the_board_nobody_can_tell(box, capsys):
    box({k: {"state": "unavailable", "level": "warn", "headline": "No sensor board"}
         for k in ("guard", "proof", "jam")}, talking=False)
    assert run(capsys)[0] == 2
    box({"jam": {"state": "ok", "level": "warn"}})
    assert run(capsys)[0] == 1


def test_without_an_engine_the_newest_scan_speaks(box, capsys):
    config = box(fresh=False, why=client.NOT_RUNNING)
    status, out, _ = run(capsys)
    assert status == 2 and client.NOT_RUNNING in out
    (config.results_dir / "r.json").write_text(json.dumps({
        "run_id": "r", "started_at": "2027-01-15T10:00:00Z", "finished_at": "2027-01-15T11:05:00Z",
        "stats": {"radio": {"doors": {"state": "ok", "level": "none", "headline": "No hotspot"}}}}))
    status, out, _ = run(capsys, "doors")
    assert status == 2 and "Side doors: No hotspot" in out and "From the scan of 15 Jan, " in out
    assert "no scan has a record of it" in run(capsys, "air")[1]


def test_switched_off_is_said_and_nothing_else(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_config", lambda: Config(root=tmp_path, radio_enabled=False))
    status, out, _ = run(capsys)
    assert status == 2 and "SENTINEL_RADIO=0" in out and len(out.splitlines()) == 1


def test_only_some_things_can_be_asked(box, capsys, monkeypatch):
    box()
    asked = []
    monkeypatch.setattr(client, "ask", lambda config, key, verb, **more: (
        asked.append((key, verb, more["by"])) or Answer(verb != "check", "No.\x1b[2J")))
    assert run(capsys, "guard", "off")[0] == 0
    assert run(capsys, "ears", "compare")[:2] == (0, shell.LATER + "\n")
    status, out, _ = run(capsys, "jam", "check")
    assert status == 2 and "\x1b" not in out
    for words in (("reach", "start"), ("proof", "mine"), ("guard", "forget"), ("find", "start")):
        assert run(capsys, *words)[0] == 2
    assert asked == [("guard", "off", "command line"), ("ears", "compare", "command line"),
                     ("jam", "check", "command line")]


def test_an_unknown_feature_is_named(box, capsys):
    box()
    status, out, err = run(capsys, "wifi")
    assert status == 2 and "alarms" in err and not out


def test_hostile_names_reach_the_terminal_cleaned(box, capsys):
    evil = "lamp\x1b[31m\r\n\x07" + "x" * 5000
    box({"rollcall": {"state": "ok", "headline": evil, "missing": [{"name": evil, "why": evil}]}})
    _status, out, _ = run(capsys, "rollcall")
    assert all(c.isprintable() or c == "\n" for c in out) and len(out) < 1500
    assert len(out.splitlines()) == 2
    shown = run(capsys, "rollcall", "--json")[1]
    assert "\x1b" not in shown and json.loads(shown)["features"]["rollcall"]["headline"] == evil


def test_a_finished_run_says_who_was_silent_and_what_needs_a_look():
    run_ = {"stats": {"radio": {
        "rollcall": {"state": "ok", "level": "none", "headline": "All answered"},
        "jam": {"state": "ok", "level": "bad", "headline": "Disturbed"},
        "doors": {"state": "unavailable", "level": "warn", "headline": "Not checked"},
        "guard": {"state": "ok", "level": "note", "headline": "Listened"}}}}
    assert shell.of_run(run_) == ["Roll call: All answered", "Jamming alarm: Disturbed"]
    assert shell.of_run({"stats": {}}) == []


def test_how_well_the_adapter_heard(tmp_path):
    config = Config(root=tmp_path)
    config.results_dir.mkdir(parents=True)
    assert shell.adapter_heard(config) is None
    (config.results_dir / "r.json").write_text(json.dumps({
        "run_id": "r", "started_at": "2027-01-15T10:00:00Z", "finished_at": "2027-01-15T11:05:00Z",
        "stats": {"radio": {"ears": {"state": "ok", "ears": [
            {"key": "board", "share": .9}, {"key": "adapter", "share": .81}]}}}}))
    assert shell.adapter_heard(config) == \
        "last heard with it: about 8 of 10 calls of your router (15 Jan)"
