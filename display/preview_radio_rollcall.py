# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the roll call: every state of its sheet, and the sheets of single devices. The
devices are invented; the words are the engine's own (core/radio/rollcall_words.py)."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from core.radio import rollcall_words as words
from display.model import Model, Preset, RadioNow, Running
from display.radio_parts import RadioSheet
from display.radio_rollcall import DeviceSheet, RollcallPanel, UnknownSheet

CALL = Preset("roll_call", "Roll call", "Listens to your Wi-Fi, asks who is here, and compares the "
              "two lists.", "play", "roll_call", "quick", True, True, False, "scan")
BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}
SENTENCES = {
    "not-installed": ("not_installed", "Addition not installed",
                      "Needs the radio addition on the board.", "none"),
    "silent": ("unavailable", "The board is silent",
               "The sensor board says nothing. Unplug it and plug it in again.", "warn"),
    "no-board": ("unavailable", "No sensor board",
                 "Plug the sensor board into a USB port of the Pi. It starts by itself then.",
                 "warn"),
    "not-running": ("unavailable", "Not running",
                    "The dashboard is not running, and the radio features run in it.", "none"),
    "error": ("error", "Not working", "Something went wrong here. It is tried again in a minute.",
              "warn"),
    "off": words.SWITCHED_OFF, "waiting": words.NOT_LISTENING, "unreadable": words.NOT_READABLE,
    "channel": words.other_channel(6, 11),
    "never": words.NOT_CALLED, "reading": words.READING, "wifi": words.NOT_KNOWN,
    "learning": ("learning", "Listening since 14:02", words.learning(0)[2], "none"),
}


def device(n: int, name: str, guess: str = "", *, asked: bool = False, **more) -> dict:
    short, why = words.ASKED_TWICE if asked else words.GUESS[guess]
    return {"mac": f"00:00:5E:00:53:{n:02X}", "key": f"00:00:5e:00:53:{n:02x}", "name": name,
            "kind": "Smart-home device", "ip": f"192.0.2.{30 + n}", "signal": "fair", "now": True,
            "guess": guess, "short": short, "why": why, "scan": guess != "moved", **more}


def heard(missing=(), *, unknown: int = 0, proven: bool = True, both: int = 14, unheard: int = 10,
          by: str = "adapter", seconds: int = 9, **more) -> dict:
    """What came of a comparison; the sums hold as they do in the engine."""
    n = more.pop("missing_n", len(missing))
    came = sum(more.get(k, 0) for k in ("since_run", "private", "behind", "not_asked",
                                        "unmet", "later_scan"))
    return {"answered": both + unheard, "heard": both + n + unknown + came, "both": both,
            "unheard": unheard, "missing": list(missing), "missing_n": n,
            "unknown": {"n": unknown, "proven": proven, "list": [
                {"mac": f"02:00:00:00:00:{i:02X}", "maker": maker, "signal": "strong"}
                for i, maker in enumerate(("Espressif", "", "Tuya Smart Inc.", "Samsung", "Intel"),
                                          1)][:unknown]},
            "listened": {"seconds": seconds, "by": by}, **more}


def add(show, over) -> None:
    from display.preview import MODEL, NOW

    now = NOW.timestamp()
    others = tuple(p for p in MODEL.presets if p.workflow != "roll_call")
    base = replace(MODEL, presets=(CALL, *others))
    lamp = device(1, "Kitchen lamp", asked=True)
    all_day = {"by": "board", "seconds": 8700}
    names = (device(1, "Kitchen lamp", "rare"),
             device(2, "Camera", "moved", kind="Camera", signal="strong"),
             device(3, "Heating", "often", now=False, signal="weak"))

    def result(facts: dict, *, days: float = 0, live: bool = False, deaf: str = words.not_now(
            "", False), workflow: str = "full_spectrum", **more) -> dict:
        end = now - 7800 - days * 86400
        return words.finish(facts, now, run={"id": "x", "at": end - 3600, "end": end,
                                             "workflow": workflow},
                            source="live" if live else "scan", deaf="" if live else deaf, **more)

    def without(name: str) -> dict:
        state, headline, why, level = SENTENCES[name]
        return words.without(state, headline, why, now, level)

    def model(v: dict, m: Model = base, **others) -> Model:
        return replace(m, radio=RadioNow(True, "", BOARD, {"rollcall": v, **others}))

    def sheet(name: str, m: Model, *offsets: int, of=lambda: RadioSheet(RollcallPanel())) -> None:
        def opened(offset: int):
            made = of()
            made.view.offset = offset
            return made
        for offset in (0, *offsets):
            over(f"radio-rollcall-{name}{f'-{offset}' if offset else ''}",
                 lambda offset=offset: opened(offset), m)

    one = result(heard([lamp]))
    several = result(heard(names, both=18, unheard=6, only_spoken=4, since_run=3, **all_day),
                     live=True, workflow="roll_call")
    unknown = result(heard([lamp], unknown=1))
    running = replace(base, running=Running("Full audit", "192.0.2.0/24",
                                            NOW - timedelta(minutes=12), began="x"))
    show("radio-rollcall-list", "radio", model(one))
    sheet("one", model(one), 90, 999)
    sheet("several", model(several), 90, 999)
    sheet("all", model(result(heard(both=19, unheard=5, **all_day), live=True)), 999)
    sheet("all-short", model(result(heard())), 999)
    sheet("not-all", model(result(heard(since_run=2, private=1, behind=3, not_asked=1))), 90, 999)
    sheet("unknown", model(unknown), 90)
    sheet("unknown-not-proven", model(result(heard(unknown=2, proven=False))))
    sheet("unknown-guarded", model(result(heard([lamp], unknown=1), guarded=True)), 999)
    sheet("most-silent", model(result(heard(missing_n=19, both=1, unheard=0, apart=True))), 90)
    sheet("nobody", model(result(heard(both=0, unheard=24))))
    sheet("first-scan", model(result(heard(unmet=3))), 90)
    alone = result(heard(both=1, unheard=23, points=1, hinted=1, **all_day), live=True)
    sheet("router-alone", model({**alone, "why": words.not_now(words.NO_DEVICE, True)}), 90)
    sheet("old", model(result(heard([lamp]), days=9)))
    sheet("many", model(result(heard([device(i, f"Lamp {i}", "weak") for i in range(1, 12)],
                                     both=1204, unheard=30, overheard=2, more=True,
                                     asked={"n": 16, "left": 3, "back": []}, by="both",
                                     seconds=640))), 90, 180, 270, 999)
    sheet("deaf", model(result(heard([lamp]), deaf=words.not_now(SENTENCES["off"][2], True))), 999)
    sheet("long-names", model(result(heard((
        device(1, "<script>alert(1)</script>", "rare"),
        device(2, "مصباح المطبخ الكبير جدا في الطابق", "often"),
        device(3, "LampBehindTheCupboardInTheSecondRoomLeft", asked=True),
        device(4, "", kind="", ip="")), **all_day), live=True)), 60, 120)
    for name in SENTENCES:
        sheet(name, model(without(name)))
    sheet("scanning", model(one, running))
    sheet("scanning-no-result", model(without("not-installed"), running))
    sheet("read-only", model(one, replace(base, readonly=True)), 999)
    sheet("no-roll-call-yet", model(without("never"), replace(MODEL, presets=others)))
    sheet("opening", model({k: one[k] for k in ("state", "why", "headline", "level")}))
    sheet("first-moment", model({}))

    # The row "Find this device" is there for whom Find it can look for.
    ready = {"find": {"state": "ok", "why": "", "headline": "", "level": "none", "candidates": [
        {"key": f"00:00:5e:00:53:{n:02x}", "name": "", "ip": ""} for n in range(64)]}}
    long = device(3, "LampBehindTheCupboardInTheSecondRoomLeft")
    for name, v, d in (("asleep", several, names[0]), ("moved", several, names[1]),
                       ("asked", one, lamp), ("long-name", result(heard([long])), long)):
        sheet(f"device-{name}", model(v, **ready), 999, of=lambda v=v, d=d: DeviceSheet(v, d))
    sheet("device-answered", model(result(heard())), of=lambda: DeviceSheet(one, lamp))
    doubtful, many = result(heard(unknown=2, proven=False)), result(heard(unknown=24))
    sheet("unknown-one", model(unknown), of=lambda: UnknownSheet(unknown))
    sheet("unknown-two", model(doubtful), 999, of=lambda: UnknownSheet(doubtful))
    sheet("unknown-many", model(many), 999, of=lambda: UnknownSheet(many))
    sheet("unknown-answered", model(one), of=lambda: UnknownSheet(unknown))
