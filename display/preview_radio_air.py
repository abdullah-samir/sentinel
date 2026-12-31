# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the sheet "Live picture" in every state, of what OK opens on it, and of its row on
the page Radio. The words are the engine's own (core/radio/air_words.py). The air is invented:
an ordinary day is about as busy as in the sweeps of real scans, the oven and the music are only
what one would expect."""
from __future__ import annotations

import math
import random
from dataclasses import replace
from typing import Callable, List, Optional, Sequence, Tuple

from core.radio import air_five_words, air_words
from core.radio.air_rules import LIKELY, MAYBE, SURE, Label
from core.radio.air_watch import LETTERS, NOT_HEARD
from core.radio.client import NOT_RUNNING
from core.radio.parts import NO_BOARD, SILENT
from display.model import Model, RadioNow
from display.radio_air import AirPanel, Explain
from display.radio_air_five import FivePanel
from display.radio_parts import RadioSheet

BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": False, "fault": ""}
WIFI, WIFI_11 = Label("wifi", SURE, 28, 46, 6), Label("wifi", LIKELY, 53, 71, 11)
BEACONS, MUSIC = Label("beacons", LIKELY, 2, 80), Label("hopping", MAYBE, 2, 80)
OVEN, STEADY = Label("oven", MAYBE, 40, 75), Label("steady", LIKELY, 51, 53)
UNKNOWN = Label("unknown", MAYBE, 10, 16)
CLOSER, SLOWER = air_words.PACE["oven"], air_words.PACE["lost"]


# --------------------------------------------------------------------------- #
# invented air: how often each MHz above 2400 is busy
# --------------------------------------------------------------------------- #
def evening(mhz: int) -> float:
    if 28 <= mhz <= 46:
        return .04
    return .03 if min(abs(mhz - spot) for spot in (2, 26, 80)) <= 2 else .001


def oven(mhz: int) -> float:
    return evening(mhz) + .48 * math.exp(-((mhz - 57) / 13) ** 4)


def music(mhz: int) -> float:
    return evening(mhz) + .04


def download(mhz: int) -> float:
    return .7 if 53 <= mhz <= 71 else evening(mhz)


def steady(mhz: int) -> float:
    return .97 if 51 <= mhz <= 53 else evening(mhz)


def full(mhz: int) -> float:
    return .65


def nothing(mhz: int) -> float:
    return 0.0


def rows(*parts: Tuple[int, Optional[Callable[[int], float]]]) -> List[str]:
    """``(seconds, air)`` one after the other, the newest first; None: nobody listened."""
    rng = random.Random(7)
    return ["".join(LETTERS[sum(rng.random() < air(mhz) for _ in range(20))]
                    if 1 <= mhz <= 80 else NOT_HEARD for mhz in range(84)) if air else ""
            for seconds, air in parts for _ in range(seconds)]


def looks(*parts: Tuple[int, Optional[Callable[[int], float]]], beat: Sequence[int] = ()
          ) -> List[str]:
    """The same for the picture that runs: ``(tenths of a second, air)``, one look of each radio
    in a row. ``beat``: these MHz are only busy in one half of each wave of the mains, as with an
    oven; a look goes through the band in 47.5 ms, so in a row they are stripes."""
    rng = random.Random(11)

    def busy(tenth: int, air: Callable[[int], float], mhz: int, side: int) -> bool:
        wave = (5.32 * tenth + mhz * .0275 + side * .4) % 1
        return rng.random() < air(mhz) + (.9 if mhz in beat and wave < .5 else 0)

    def row(tenth: int, air: Callable[[int], float]) -> str:
        return "".join("0AK"[busy(tenth, air, mhz, 0) + busy(tenth, air, mhz, 1)]
                       if 1 <= mhz <= 80 else NOT_HEARD for mhz in range(84))
    airs = [air for tenths, air in parts for _ in range(tenths)]
    return [row(i, air) if air else "" for i, air in enumerate(airs)]


# --------------------------------------------------------------------------- #
# what the engine shows
# --------------------------------------------------------------------------- #
def running(*found: Label, reason: str = "", new: Optional[Tuple[int, int]] = None,
            own: Optional[int] = 6, signals: bool = False, note: str = "") -> dict:
    """``reason``: a word of air_rules.verdict, "few" while it is too early for names."""
    labels = air_words.shown(found, own, new, linked=own)
    return {"state": "ok", "why": "", "headline": air_words.headline(labels, reason, signals),
            "level": air_words.level(reason), "at": 1.0, "active": True, "ended": "",
            "own_channel": own, "labels": labels,
            "say": air_words.say(reason, bool(labels), new is not None, signals),
            "example": None, "examples": [], "model": None, "note": "",
            "pace_note": note}


RECORDED = {"id": "20270115-143200-4f3a", "name": "", "at": 1_800_000_000.0, "seconds": 60,
            "state": "ready", "level": "none", "adapter": False, "bytes": 41_000,
            "line": "Maybe a microwave oven ran for 41 seconds, around channels 8 to 12. Your Wi-Fi "
                    "is there as well."}


def recording(v: dict, *last: dict, seconds: Optional[int] = None,
              until: Optional[int] = 60) -> dict:
    """``seconds``: one runs for so long. ``last``: those that are there, the newest first."""
    now = None if seconds is None else {
        "id": "20270115-144000-0000", "since": 0.0, "seconds": seconds, "until": until,
        "adapter": False, "channel": None, "by": "panel"}
    return {**v, "recording": now, "recordings": list(last)}


def still(reason: str, ended: str = "", **more) -> dict:
    """It does not run now. ``reason``: a key of air_words.STATES, or a feature's title."""
    state, level, headline, why = air_words.state(reason)
    return {**running(WIFI), "state": state, "level": level, "headline": headline, "why": why,
            "active": state != "off", "ended": ended, **more}


def model(base: Model, v: dict, heard: Sequence[str] = (), names_in: int = 0,
          flow: Sequence[str] = (), pace: str = "") -> Model:
    """``flow``: the tenths of a second, when the board looks that often."""
    pulse = {"rows": list(heard), "start": "", "names_in": names_in, "example_left": None,
             "flow": {"n": 17982345, "ms": 100, "rows": list(flow)}, "rate": 9.4 if flow else 1.0,
             "pace": pace or ("fast" if flow else "slow")}
    return replace(base, radio=RadioNow(True, "", BOARD, {"air": v}, {"air": pulse}))


USUAL, WITH_OVEN = rows((40, evening)), rows((8, oven), (32, evening))
LOUD, SILENCE = rows((40, download)), rows((40, nothing))
CALM = looks((120, evening))
STATES = {
    "running": (running(WIFI, BEACONS), USUAL, 0, CALM),
    "running-first-second": (running(reason="few"), USUAL[:1], 14, CALM[:9]),
    "running-microwave": (running(WIFI, BEACONS, OVEN), WITH_OVEN, 0,
                          looks((120, evening), beat=range(44, 71))),
    "running-looks-closer": (running(WIFI, BEACONS, note=CLOSER), WITH_OVEN, 0,
                             looks((120, evening), beat=range(44, 71)), "close"),
    "slower": (running(WIFI, BEACONS, note=SLOWER), USUAL),
    "running-slower": (running(reason="full", note=air_words.PACE["full"]), rows((40, full)), 0,
                       rows((120, full)), "close"),
    "running-download": (running(WIFI, WIFI_11, BEACONS), rows((6, download), (34, evening)), 0,
                         looks((22, download), (98, evening))),
    "running-music": (running(WIFI, BEACONS, MUSIC), rows((40, music)), 0, looks((120, music))),
    "running-with-gaps": (running(WIFI, BEACONS), USUAL, 0,
                          looks((6, evening), (5, None), (14, evening), (2, None), (93, evening))),
    "running-band-full": (running(reason="full"), rows((40, full)), 0, looks((120, full))),
    "recording": (recording(running(WIFI, BEACONS), RECORDED, seconds=18), USUAL, 0, CALM),
    "recording-until-stop": (recording(running(WIFI), seconds=247, until=None), USUAL, 0, CALM),
    "recording-paused": (recording(still("Find it"), seconds=31), USUAL),
    "recorded": (recording(running(WIFI, BEACONS), RECORDED), USUAL, 0, CALM),
    "studying": (recording(running(WIFI, BEACONS), {**RECORDED, "state": "studying", "line": "",
                                                    "name": "Kitchen"}), USUAL, 0, CALM),
    "starting": (running(reason="few"), [], 14),
    "first-rows": (running(reason="few"), USUAL[:5], 9),
    "ordinary-day": (running(WIFI, BEACONS), USUAL),
    "microwave": (running(WIFI, BEACONS, OVEN), WITH_OVEN),
    "music": (running(WIFI, BEACONS, MUSIC), rows((10, music), (30, evening))),
    "download": (running(WIFI, WIFI_11, BEACONS), rows((6, download), (34, evening))),
    "steady": (running(WIFI, STEADY), rows((40, steady))),
    "something-new": (running(WIFI, BEACONS, new=(53, 71)), rows((3, download), (37, evening))),
    "more-than-three": (running(WIFI, WIFI_11, BEACONS, OVEN, UNKNOWN), WITH_OVEN),
    "nothing-strong": (running(), SILENCE),
    "signals-without-a-name": (running(signals=True), rows((2, download), (8, evening)) * 4),
    "board-too-slow": (running(reason="slow"), rows((1, evening), (2, None)) * 10),
    "band-full": (running(reason="full"), rows((9, full), (31, evening))),
    "band-full-and-new": (running(reason="full", new=(1, 80)), rows((40, full))),
    "box-sends": (running(reason="own"), LOUD),
    "radios-disagree": (running(reason="disagree"), USUAL),
    "radios-deaf": (running(reason="deaf"), SILENCE),
    "one-radio-silent": (running(WIFI, BEACONS, reason="one"), USUAL),
    "one-radio-no-names": (running(reason="one"), SILENCE),
    "one-radio-many-names": (running(WIFI, WIFI_11, BEACONS, OVEN, reason="one"), WITH_OVEN),
    "after-a-pause": (running(reason="few"),
                      rows((4, oven), (6, None), (5, oven), (20, evening)), 10),
    "network-on-3": (running(replace(WIFI, wifi=3), own=3), USUAL),
    "network-on-12": (running(BEACONS, own=12), USUAL),
    "no-network": (running(replace(WIFI, sure=LIKELY), BEACONS, own=None), USUAL),
    "scan": (still("scan"), WITH_OVEN),
    "scan-at-the-start": (still("scan"), []),
    "other-feature": (still("Movement radar"), WITH_OVEN),
    "radios-in-use": (still("in use"), WITH_OVEN),
    "board-restarted": (still("restarted"), WITH_OVEN),
    "no-answer": (still("no answer"), WITH_OVEN),
    "board-silent": (still("no answer", why=SILENT, headline="The board is silent"), WITH_OVEN),
    "no-board": (still("no answer", why=NO_BOARD, headline="No sensor board"), []),
    "few-channels": (still("few"), []),
    "radios-silent": (still("silent"), []),
    "switched-off": (still("sweeps off"), []),
    "not-started": (still("left"), []),
    "nobody-looked": (still("left", "left"), WITH_OVEN),
    "an-hour-is-over": (still("hour", "hour"), WITH_OVEN),
    "somebody-stopped-it": (still("stopped", "stopped"), WITH_OVEN),
    "lost-frames": (still("lost", "guard"), WITH_OVEN),
    "board-restarted-twice": (still("restarts", "guard"), []),
    "no-dashboard": ({"state": "unavailable", "why": NOT_RUNNING, "headline": "Not running",
                      "level": "none", "at": 0.0}, []),
}


# --------------------------------------------------------------------------- #
# 5 GHz
# --------------------------------------------------------------------------- #
CHANNELS_5 = (*range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4))
MISSING = "No USB stick for 5 GHz is plugged in."


def five(**more) -> dict:
    """The live picture runs on 2.4 GHz, and this is what the view says about 5 GHz."""
    return {**running(WIFI, BEACONS), "five": {
        "active": True, "missing": "", "free": True, "why": "", "left": 840, "own": [36],
        "headline": "Busiest: 36 to 48, 40 %", "looked": True, **more}}


def heard(channel: int) -> List[float]:
    """[share of the time with frames of 20, 40, 80, 160 MHz]"""
    return [.07 if channel == 48 else .01, 0, .33, 0] if channel <= 48 else \
        [.02, .06, 0, 0] if channel in (116, 120) else \
        [.01, 0, 0, .12] if 100 <= channel <= 128 else \
        [0, 0, .12, 0] if 149 <= channel <= 161 else [0, 0, 0, 0]


PULSE_5 = {"five": {
    "channels": list(CHANNELS_5), "round": 9, "here": 100, "networks": [], "who": [],
    "columns": [[c, heard(c), c in (116, 120), 120] for c in CHANNELS_5],
    "said": "Most was sent on channels 36 to 48: at least 40 % of the time. Your Wi-Fi is there."},
    "five_rows": {"n": 9, "ms": 9600, "rows": [[None if i == 8 and c > 64 else round(
        100 * sum(heard(c))) for c in CHANNELS_5] for i in range(9)]}}
OFF_5 = {"active": False, "left": 0, "headline": ""}
STATES_5 = {
    "running": (five(), PULSE_5),
    "begins": (five(), {"five": {**PULSE_5["five"], "columns": [], "said": air_five_words.FIRST}}),
    "recording": ({**five(), "recording": {"band": "5", "seconds": 12, "until": 60}}, PULSE_5),
    "not-started": (five(**OFF_5), {}),
    "ended": (five(**OFF_5, why=air_five_words.ENDED["long"]), PULSE_5),
    "scan": (five(**OFF_5, free=False, why=air_five_words.SCANNING), {}),
    "no-stick": (five(**OFF_5, free=False, missing=MISSING), {}),
}


def model_5(base: Model, v: dict, pulse: dict) -> Model:
    return replace(base, radio=RadioNow(True, "", BOARD, {"air": v}, {"air": pulse}))


def add(show, over) -> None:
    from display.preview import MODEL
    for name, state in STATES_5.items():
        over(f"radio-air-five-{name}", lambda: RadioSheet(FivePanel()), model_5(MODEL, *state))

    def sheet(asked: float = -math.inf) -> RadioSheet:
        part = AirPanel()
        part.asked = asked
        return RadioSheet(part)

    def explained(offset: int = 0) -> Explain:
        out = Explain(AirPanel())
        out.view.offset = offset
        return out

    def rest() -> RadioSheet:
        out = sheet()
        out.view.offset = 999
        return out

    shown = {name: model(MODEL, *state) for name, state in STATES.items()}
    for name, m in shown.items():
        over(f"radio-air-{name}", sheet, m)
    over("radio-air-just-opened", lambda: sheet(0.0), shown["not-started"])
    for name in ("not-started", "lost-frames"):
        over(f"radio-air-read-only-{name}", sheet, replace(shown[name], readonly=True))
    for choice in ("own", "wifi-11", "ble"):
        def larger(shown: str = choice) -> RadioSheet:
            it = sheet()
            it.part.choice = shown
            return it
        over(f"radio-air-show-{choice}", larger, shown["running-download"])
    over("radio-air-recorded-end", rest, shown["recorded"])
    over("radio-air-microwave-end", rest, shown["microwave"])
    for i, offset in enumerate((0, 90, 180, 999), 1):
        over(f"radio-air-explain-{i}", lambda at=offset: explained(at), shown["microwave"])
    for name in ("music", "starting", "band-full", "one-radio-silent", "scan", "running",
                 "running-looks-closer", "slower"):
        over(f"radio-air-explain-{name}", explained, shown[name])
    for name in ("not-started", "microwave", "radios-deaf"):
        show(f"radio-air-row-{name}", "radio", shown[name])
