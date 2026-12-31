# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of "Find it": the list, the meter in every state, how a search ends, the places and
the refusals. Also the views and quick values they are made of, which the tests use as well."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import Callable, List, Optional

from core.adapters import NO_EAR, ONLY_SEARCHED
from core.radio import find_words
from display import radio_find
from display.model import Job, RadioNow
from display.overlays import Message
from display.pages import Layout
from display.radio_parts import RADIO, RadioSheet
from display.sheets import Sheet

BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}
ID = 7                                      # the number of the search in the pictures


def device(key: str, name: str, ip: str, what: str, heard: Optional[bool] = None,
           rssi: Optional[int] = None, place: str = "", cable: bool = False) -> dict:
    return {"key": key, "name": name, "what": what, "ip": ip, "place": place, "heard": heard,
            "rssi": rssi, "cable": cable}


CAMERA = device("cam", "Garage camera", "192.0.2.40", "Camera", True, -61)
LAMP = device("lamp", "Lamp", "192.0.2.21", "Smart plug", True, -48, "Hallway, on the ceiling")
NAMELESS = device("esp", "", "192.0.2.77", "Espressif smart-home device", True, -83)
ROUTER = device("router", "Router", "192.0.2.1", "Router")
DEVICES = [CAMERA, LAMP, device("print", "Printer", "192.0.2.23", "Printer", False),
           device("tv", "TV", "192.0.2.42", "TV", False, None, "Living room"), NAMELESS,
           device("nas", "NAS", "192.0.2.12", "Server", False, cable=True)]
LONG = device("long", "Camera above the back door of the shop", "192.0.2.93", "Camera", True, -80,
              "Room 2, behind the big shelf")
EVIL = [device("x", "<script>alert(1)</script><b>free", "192.0.2.90", "Camera", True, -50),
        device("y", "شبكة المختبر", "192.0.2.91", "TV", True, -70),
        device("z", "\U0001F600" * 8, "192.0.2.92", "TV", True, -70), LONG]

LISTENS = {
    "board": "The sensor board listens with its big antenna.",
    "adapter": "The USB Wi-Fi adapter listens, so a scan ends the search. With the radio "
               "addition on the sensor board it would go on.",
    "link": "The Pi's own Wi-Fi listens, about 6 seconds late."}


def view(**more) -> dict:
    """What the engine shows while nobody searches."""
    return {"state": "ok", "level": "none", "headline": "Choose a device and walk", "why": "",
            "at": 1.0, "active": False, "target": None, "by": "", "since": None,
            "source": "board", "band": "", "note": LISTENS["board"], "ended": None,
            "candidates": DEVICES,
            "places": [], "used": [], **more}


def searching(d: dict = CAMERA, **more) -> dict:
    target = {"id": ID, "mac": "02:00:00:00:00:01", "door": False,
              **{f: d[f] for f in ("key", "name", "what", "ip", "place")}}
    return view(**{"level": "note", "headline": f"Looking for {d['name'] or d['ip']}"[:34],
                   "active": True, "target": target, "by": "panel", "since": 1.0, "band": "2.4",
                   "note": "",
                   **more})


def ended(why: str, again: bool = True, d: dict = CAMERA, **more) -> dict:
    return view(ended={"id": ID, "key": d["key"], "name": d["name"], "why": why, "again": again,
                       "by": "", "at": 1.0}, **more)


def pulse(word: str, step: Optional[int] = None, say: str = "", hint: str = "", mood: str = "",
          series: str = "") -> dict:
    return {"id": ID, "word": word, "step": step, "say": say, "hint": hint, "mood": mood,
            "rssi": None, "ago": 0.2, "series": walk(series), "still": False}


def walk(kind: str) -> List[Optional[int]]:
    """The strengths of a minute, invented."""
    chance = random.Random(4)
    level = {"up": lambda i: -82 + 24 * min(1.0, i / 48),
             "peak": lambda i: -84 + 48 * math.sin(min(1.0, i / 52) * math.pi / 2),
             "past": lambda i: -80 + 36 * math.exp(-((i - 40) / 11) ** 2),
             "down": lambda i: -62 - 25 * max(0.0, (i - 20) / 40),
             "stops": lambda i: -60 if i < 48 else None,
             "seldom": lambda i: -66 if i % 20 in (4, 5) else None,
             "gaps": lambda i: -70 if i % 7 not in (3, 4) else None,
             "two": lambda i: -42 if i % 2 else -78}.get(kind, lambda i: None)
    return [None if level(i) is None else round(level(i) + chance.uniform(-3, 3))
            for i in range(60)]


# Every line of the engine's words, see core/radio/part_find.py.
WORDS = {
    "listening": pulse("Listening", hint="Walk slowly. Stand still now and then."),
    "not-yet": pulse("Not heard yet", hint="It may sleep, be far away, or use a cable, "
                                           "5 GHz or another channel."),
    "cannot-ask": pulse("Not heard yet", hint="The box cannot ask it now, it only listens. "
                                              "Walk on, or try later."),
    "quiet-cannot-ask": pulse("Quiet", None, "Not heard for 40 s", "The box cannot ask it.",
                              "trouble", "stops"),
    "warmer": pulse("Warm", 3, "Getting warmer", mood="good", series="up"),
    "colder": pulse("Cold", 1, "Getting colder", "Warmest 20 s ago", series="past"),
    "same": pulse("Hot", 4, "About the same", series="peak"),
    "too-few": pulse("Cool", 2, "Stand still for 5 s", "Then try the next spot.", series="gaps"),
    "link": pulse("Warm", 3, "Stand still for 10 s", "Then try the next spot.", series="gaps"),
    "very-hot": pulse("Very hot", 5, "Look around here", "Also behind the wall.", "good", "peak"),
    "very-cold": pulse("Very cold", 0, "Getting colder", "Warmest 45 s ago", series="down"),
    "seldom": pulse("Cool", 2, "It speaks seldom", "Wait at each spot.", "trouble", "seldom"),
    "quiet": pulse("Quiet", None, "Not heard for 12 s", "Stand still and wait.", "trouble",
                   "stops"),
    "quiet-seldom": pulse("Quiet", None, "Not heard for 9 min", "It speaks seldom.", "trouble"),
    "no-wifi": pulse("Quiet", None, "Box has no Wi-Fi", "It cannot ask now.", "trouble", "stops"),
    "no-wifi-link": pulse("Quiet", None, "Box has no Wi-Fi", "Go back a little.", "trouble",
                          "stops"),
    "board-restarted": pulse("Quiet", None, "Board restarted", "It goes on by itself.", "trouble",
                             "stops"),
    "no-strength": pulse("Heard", None, "Strength unknown", "Go to another spot.", "trouble",
                         "stops"),
    "two-senders": pulse("Unclear", None, "Two strengths", "Perhaps two devices.", "trouble",
                         "two"),
}

ENDS = {
    "time": ended("Stopped after 10 minutes."),
    "nobody": ended("Stopped: nobody was looking."),
    "scan": ended("Stopped: a scan needs the USB Wi-Fi adapter. Look again when it is over.",
                  again=False),
    "wanted": ended("Stopped: something else needs the USB Wi-Fi adapter."),
    "board": ended("Stopped: the sensor board is silent."),
    "adapter": ended("Stopped: the USB Wi-Fi adapter does not listen. Is it plugged in? The "
                     "dashboard's log says why."),
    "never-opened": ended("Not started. There is no second USB Wi-Fi adapter."),
    "fault": ended("Stopped by a fault. The dashboard's log says why."),
    "dashboard": ended("Stopped in the dashboard."),
    "unknown": view(),
}

REFUSED = {
    "scan": "Not started: a scan is using the USB Wi-Fi adapter. Look again when it is over.",
    "no-ear": "Not started: nothing can listen now. The radio addition is not on the sensor "
              "board, and no USB Wi-Fi adapter is free.",
    "channel": "Not started: this device is on channel 11, the sensor board hears channel 6. No "
               "USB Wi-Fi adapter is free.",
    "five": "Not started: " + find_words.not_heard_on(36, True, ONLY_SEARCHED["5"]),
    "other": "Not started: the dashboard is looking for another device. Stop that search first.",
    "gone": "Not started: this device is not in the list.",
    "phone": "Not started: Find it does not follow phones, and the scans take this device for "
             "one.",
    "door": "Not started: nobody knows for sure that this device has opened a hotspot. See Side "
            "doors.",
    "no-address": "Not saved: this device has no hardware address yet. Scan the network first.",
    "disk": "Not saved: the disk is full or takes no changes.",
}

ONLY_ROUTER = ("Only the router can be looked for now. The others need the radio addition on the "
               "sensor board, or a free USB Wi-Fi adapter.")
LISTS = {
    "idle": view(),
    "adapter": view(source="adapter", note=LISTENS["adapter"], candidates=[
        {**d, "heard": None, "rssi": None} for d in DEVICES]),
    "five": view(note=f"{LISTENS['board']} {find_words.BOTH}"),
    "no-five": view(note=f"{LISTENS['board']} {NO_EAR['5']}"),
    "points-only": view(state="not_installed", headline="Only access points",
                        why=find_words.POINTS_ONLY, source="search",
                        note=find_words.EARS["search"], candidates=[ROUTER]),
    "running": searching(LAMP),
    "router-only": view(state="not_installed", headline="Only the router for now",
                        why=ONLY_ROUTER, source="link", note=LISTENS["link"],
                        candidates=[ROUTER]),
    "reading": view(state="waiting", headline="Waiting", why="The list of devices is being read.",
                    source="", note="", candidates=[]),
    "no-device": view(state="waiting", headline="Scan the network first", source="", note="",
                      why="No scan has found a device yet. Scan the network first.",
                      candidates=[]),
    "scan": view(state="unavailable", headline="Waits for the scan to end", source="", note="",
                 why="A scan is using the USB Wi-Fi adapter. Look again when it is over."),
    "busy": view(state="unavailable", headline="Waits for the USB adapter", source="", note="",
                 why="The USB Wi-Fi adapter is busy (Reach test). Look again when it is free."),
    "no-ear": view(state="unavailable", level="warn", headline="Nothing can listen now",
                   source="", note="", why="The sensor board says nothing, and no USB Wi-Fi "
                   "adapter is free. Check the cable of the board."),
    "hostile": view(candidates=EVIL),
}
# As the engine and its client show it when the feature itself cannot say anything.
FAULT = {"state": "error", "level": "warn", "headline": "Not working", "at": 1.0,
         "why": "Something went wrong here. It is tried again in a minute."}
NOT_RUNNING = "The dashboard is not running, and the radio features run in it."


def add(show, over) -> None:
    from display.preview import CLOCK, MODEL

    def model(v: dict, p: Optional[dict] = None, **more):
        return replace(MODEL, radio=RadioNow(True, "", BOARD, {radio_find.KEY: v},
                                             {radio_find.KEY: p} if p else {}), **more)

    def at_end(make: Callable[[], Sheet], m) -> Callable[[], Sheet]:
        """The sheet after DOWN was pressed until nothing more comes."""
        def scrolled() -> Sheet:
            sheet = make()
            layout = Layout(sheet.blocks(m, CLOCK))
            while layout.can(sheet.view, 1):
                layout.move(sheet.view, 1)
            return sheet
        return scrolled

    def the_list() -> Sheet:
        return RadioSheet(RADIO[radio_find.KEY])

    def meter(d: dict = CAMERA) -> Callable[[], Sheet]:
        return lambda: radio_find.MeterSheet(RADIO[radio_find.KEY], d["key"], d["name"] or d["ip"],
                                             search=ID)
    show("radio-find", "radio", model(searching()))
    for name, v in LISTS.items():
        over(f"find-list-{name}", the_list, model(v))
        if name in ("idle", "adapter", "five", "no-five", "points-only", "router-only"):
            over(f"find-list-{name}-end", at_end(the_list, model(v)), model(v))
    over("find-list-first-look", the_list, model({f: view()[f] for f in (
        "state", "why", "headline", "level")}))
    over("find-list-fault", the_list, model(FAULT))
    over("find-list-not-running", the_list, model({**FAULT, "state": "unavailable",
                                                   "level": "none", "why": NOT_RUNNING}))
    over("find-list-read-only", the_list, model(view(), readonly=True))

    for name, p in WORDS.items():
        source = "link" if "link" in name else "board"
        over(f"find-meter-{name}", meter(), model(searching(source=source), p))
    over("find-meter-no-news", meter(), model(searching()))
    alone = "The box only listens now. Another device has its address now."
    for name, v, d in (("details", searching(), CAMERA),
                       ("details-long", searching(LONG, source="adapter", note=alone), LONG),
                       ("details-unnamed", searching(NAMELESS, source="link"), NAMELESS),
                       ("details-five", searching(LAMP, source="adapter", band="5",
                                                  note=find_words.NOW_ON["5"]), LAMP),
                       ("details-search", searching(ROUTER, source="search", band="5",
                                                    candidates=[ROUTER],
                                                    note=find_words.EARS["search"]), ROUTER)):
        m = model(v, WORDS["warmer"])
        over(f"find-meter-{name}", at_end(meter(d), m), m)
    for d in EVIL:
        over(f"find-meter-hostile-{d['key']}", meter(d), model(searching(d, candidates=EVIL),
                                                              WORDS["same"]))
    for name, v in ENDS.items():
        over(f"find-ended-{name}", meter(), model(v))
    over("find-ended-engine-gone", meter(), replace(MODEL, radio=RadioNow(False, NOT_RUNNING)))
    over("find-ended-engine-fault", meter(), model(FAULT))

    app = _Sheets(model(searching(used=[LAMP["place"], "Shelf above the washing machine"])))
    over("find-where", lambda: app.places(CAMERA))
    known = _Sheets(model(searching(LAMP, used=["Room 2, behind the big shelf"])))
    over("find-where-known", lambda: known.places(LAMP))
    over("find-where-end", at_end(lambda: known.places(LAMP), known.m))
    over("find-where-exactly", lambda: app.places(CAMERA, "Kitchen"))
    over("find-saving", meter(), model(searching(), WORDS["same"], job=Job("radio place", 0.0)))
    for name, d, place in (("saved", CAMERA, "Kitchen, in a cupboard"),
                           ("saved-unnamed", NAMELESS, "Hallway, on the ceiling"),
                           ("forgotten", LAMP, "")):
        over(f"find-{name}", lambda d=d, place=place: radio_find.saved(
            d["name"] or d["ip"], place, bool(d["name"])))
    for name, words in REFUSED.items():
        over(f"find-refused-{name}", lambda words=words: Message("Find it", (words,)))


class _Sheets:
    """As much of the panel as is needed to open the sheets with the places."""

    def __init__(self, m) -> None:
        self.m, self.overlay, self.under = m, None, []

    def model(self):
        return self.m

    def open(self, sheet: Sheet) -> None:
        self.overlay = sheet

    def close(self) -> None:
        self.overlay = None

    def places(self, d: dict, room: str = "") -> Sheet:
        """"Where is it?" for this device, or after a room was chosen "Where exactly?"."""
        meter = radio_find.MeterSheet(RADIO[radio_find.KEY], d["key"], d["name"], search=ID)
        meter.here(self)
        if room:
            self.overlay.pick(self, room)
        return self.overlay
