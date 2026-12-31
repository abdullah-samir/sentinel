# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the jamming alarm in every state that core/radio/jam_words.py knows, with the
words from there and invented figures: nobody has disturbed anything for them."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Dict

from core.radio import KEYS, jam_far_words as F, jam_words as W
from core.radio.client import NOT_RUNNING
from core.radio.parts import NO_BOARD, SILENT
from display.model import Job, RadioNow
from display.overlays import Message
from display.pages import Layout
from display.radio_jam import JamPanel, Numbers
from display.radio_parts import RadioSheet

NOW = datetime(2026, 3, 14, 14, 7).timestamp()          # as the clock of the pictures shows it
FILL = {"ch": 6, "own": 11, "h": W.quiet_for(5 * 3600), "look": W.look(NOW - 180, NOW),
        "at": W.clock(NOW - 300, NOW), "day": W.clock(NOW - 300, NOW, "today"),
        "took": W.took(250), "cause": W.CAUSE["strong"], "n": 4, "need": 6,
        "quiet": W.clock(NOW - 60, NOW), "seen": W.clock(NOW - 60, NOW),
        "what": W.STATES["strong"][2]}
FIGURES = {"heard": (62, 14), "router": (97, 65), "strong": (9, 66), "narrow": (4, 3),
           "reserved": (3, 0)}
BASIC = ("heard", "strong")                             # what today's board can measure
FULL = ("heard", "router", "strong", "reserved")        # ... and with the addition
LAST = {"last_alarm": {"text": W.LAST.format(
    at=W.clock(NOW - 150000, NOW), took=W.took(250), cause=W.CAUSE["strong"])}}
LOOK, ADDITION = {"can_look": True}, {"not_measured": W.NO_ADDITION}


def sign(key: str, word: str = "usual", n: int = -1, bad: bool = False, about: str = "") -> dict:
    """One sign as the view has it. ``key`` "narrow": strong signals on a part of the channel."""
    name, what = W.SIGNS["strong" if key == "narrow" else key]
    here, usual = FIGURES[key]
    n = here if n < 0 else n
    return {"key": key, "name": name, "word": word, "value": W.VALUE[key][0].format(n=n),
            "text": W.VALUE[key][1].format(n=n, ch=6), "bad": bad,
            "usual": W.USUAL[key].format(n=usual) if word else "",
            "about": about or what.format(ch=6)}


def signs(keys=BASIC, **changed) -> dict:
    """All of them as usual, but for those that are ``changed``: key=(word, figure[, bad])."""
    return {"signs": [sign(k, *changed.get(k, ())) for k in keys]}


def view(state: str, **more) -> dict:
    """The view in this state of W.STATES, with the fields that belong to it."""
    now, level, headline, why = W.STATES[state]
    return {"state": now, "level": level, "headline": headline.format(**FILL),
            "why": why.format(**FILL), "at": NOW, "verdict": None, "checking": False,
            "can_look": False, "learned_h": 4, "need_h": 6, "signs": [], "todo": [],
            "not_measured": "", "looked": "", "last_alarm": None, **more}


def wrong(verdict: str, keys=FULL, **changed) -> dict:
    return view(verdict, verdict=verdict, todo=list(W.TODO[verdict]), **LOOK,
                **signs(keys, **changed))


FINE = {"verdict": "clear", **LOOK}
NEW = signs(BASIC, heard=("",), strong=("",))
LITTLE = ("little", 3, True)
VIEWS: Dict[str, dict] = {
    "nothing": view("nothing", **FINE, **signs(), **ADDITION),
    "only_box": view("only_box", **FINE, **signs(FULL)),
    "lost_link": view("lost_link", **FINE, **signs(), **ADDITION),
    "partly": view("partly", **FINE, **signs(FULL, router=("half", 46, True)), **LAST),
    "over": view("over", **FINE, **signs(), **ADDITION, last_alarm={"text": W.LAST.format(
        **FILL)}),
    "over_cut": view("over_cut", **FINE, **signs(), **ADDITION, last_alarm={
        "text": W.LAST_CUT.format(**FILL)}),
    "deaf": view("deaf", **LOOK, **signs(heard=("none", 0, True)), **ADDITION),
    "faint": view("faint", **LOOK, **signs(FULL, router=("badly", 22, True))),
    "channel": view("channel", **LOOK, **NEW, **LAST),
    "strong": wrong("strong", BASIC, heard=LITTLE, strong=("many", 97, True)) | ADDITION,
    "reserved": wrong("reserved", heard=("little", 9, True), router=("badly", 21, True),
                      reserved=("much", 98, True)),
    "router_off": wrong("router_off", router=("none", 0, True)),
    "unclear": wrong("unclear", BASIC, heard=("none", 1, True)),
    "not_here": wrong("not_here", router=("none", 0, True)),
    "strong_gone": wrong("strong_gone", BASIC, heard=LITTLE) | {"looked": W.LOOKED.format(
        at=W.clock(NOW - 60, NOW), found="Strong signals 9% of the time on channel 6. "
        "Over 66% is unusual.")},
    "again": wrong("again", BASIC) | {"looked": W.LOOKED.format(
        at=W.clock(NOW - 60, NOW), found=W.NO_ANSWER)},
    "learning": view("learning", **LOOK, **NEW, **ADDITION),
    "new_place": view("new_place", **LOOK, **NEW, **LAST),
    "start": view("start"),
    "scan": view("scan", **LAST),
    "after_scan": view("after_scan", **LAST),
    "scan_alarm": view("scan_alarm", verdict="strong", todo=list(W.TODO["strong"])),
    "carried": view("carried", **LOOK, **NEW, **LAST),
    "used": view("used", **signs(("heard",)), **ADDITION, **LAST),
    "broken": view("broken", **LOOK, **signs(("heard",)), **ADDITION),
    "few": view("few", **LOOK, **signs(("heard", "router", "reserved"))),
    "no_sweeps": view("no_sweeps", **signs(("heard",)), **LAST),
    "blind": view("blind", **LOOK, **signs(strong=("usual", 95))),
    "off": view("off"),
}


def far(name: str, **more) -> dict:
    """What the stick for 5 GHz has noticed."""
    now, level, headline, why = F.STATES[name]
    words = {**FILL, "ch": 36, "ear": "No USB stick for 5 GHz is plugged in."}
    rows = signs(("heard", "router", "reserved"))["signs"] if now == "ok" else []
    return {"far": {"state": now, "level": level, "headline": headline.format(**words),
                    "why": why.format(**words), "signs": rows, "last": "",
                    "todo": list(F.TODO.get(name, ())), **more}}


def both(name: str) -> dict:
    """The two bands as the engine puts them together: when only 5 GHz has something to tell, it
    comes first."""
    v = view("nothing", **FINE, **signs(), **far(name))
    if name in F.WHAT:
        high = v["far"]
        v |= {k: high[k] for k in ("state", "level", "why")}
        v["headline"], high["headed"] = F.ALONE.format(headline=high["headline"]), True
    return v


VIEWS |= {f"far-{name}": both(name) for name in F.STATES}
VIEWS |= {
    "far-last": view("nothing", **FINE, **signs(FULL), **far("nothing", last=F.LAST.format(
        at=FILL["day"], what=F.WHAT["unclear"], took=FILL["took"]))),
    "all-signs": view("nothing", **FINE, **signs(FULL), **LAST) | {"level": "good"},
    "energy-alone": view("nothing", **FINE, **signs(strong=("many", 78, False, W.ALONE)),
                         **ADDITION),
    "narrow": wrong("strong", ("heard", "router", "narrow", "reserved"), heard=LITTLE,
                    router=("none", 0, True), narrow=("many", 4, True)),
    "looking": view("nothing", **FINE, **signs(), **ADDITION) | {"checking": True},
    # what the base says when a feature cannot say anything itself
    "silent": {"state": "unavailable", "why": SILENT, "headline": "The board is silent",
               "level": "warn", **LAST},
    "no-board": {"state": "unavailable", "why": NO_BOARD, "headline": "No sensor board",
                 "level": "warn"},
    "not-running": {"state": "unavailable", "why": NOT_RUNNING, "headline": "Not running",
                    "level": "none"},
    "error": {"state": "error", "why": "Something went wrong here. It is tried again in a "
              "minute.", "headline": "Not working", "level": "warn"},
    "reading": {},
    "too-long": view("strong", **LOOK, not_measured="M" * 40, todo=["long words " * 9], signs=[
        {"name": "N" * 20, "word": "W" * 20, "value": "9" * 20, "usual": "u" * 40,
         "about": "<b>a\u0337</b>\x07\n" * 5}]) | {
            "headline": "<i>\U0001F600</i> \u0645\u0642\u0647\u0649 " + "H" * 40,
            "why": "Y" * 40 + " and more words" * 11},
}


def model(v: dict, **more):
    """The model of the panel while the engine shows this view."""
    from display.preview import MODEL
    board = {"open": True, "talking": True, "why": "", "channel": 6, "addition": None}
    return replace(MODEL, radio=RadioNow(True, "", board, {**dict.fromkeys(KEYS, {}), "jam": v}),
                   **more)


def scrolled(part, m, presses: int) -> RadioSheet:
    """The sheet after so many presses of DOWN."""
    from display.preview import CLOCK
    sheet = RadioSheet(part)
    for _ in range(presses):
        Layout(sheet.blocks(m, CLOCK)).move(sheet.view, 1)
    return sheet


def add(show, over) -> None:
    from display.preview import CLOCK

    def sheet(name: str, v: dict, part=JamPanel, presses: int = 0, **more) -> None:
        m = model(v, **more)
        over(f"radio-jam-{name}", lambda: scrolled(part(), m, presses), m)

    for name, v in VIEWS.items():
        sheet(name, v)
    for name in ("nothing", "all-signs", "strong", "reserved", "learning"):
        for presses in (3, 99):
            sheet(f"{name}-down-{presses}", VIEWS[name], presses=presses)
    sheet("asking", VIEWS["nothing"], job=Job("radio check", CLOCK.t))
    sheet("read-only", VIEWS["strong"], readonly=True)
    sheet("numbers", VIEWS["reserved"], Numbers)
    sheet("numbers-end", VIEWS["reserved"], Numbers, 99)
    sheet("numbers-energy-alone", VIEWS["energy-alone"], Numbers, 1)
    sheet("numbers-learning", VIEWS["learning"], Numbers)
    sheet("numbers-scan", VIEWS["scan"], Numbers)
    for name in ("nothing", "strong", "router_off"):
        show(f"radio-jam-row-{name}", "radio", model(VIEWS[name]))
    for name in ("scan", "used"):
        over(f"radio-jam-refused-{name}", lambda name=name: Message(
            JamPanel.title, (W.ANSWERS[name],)))
