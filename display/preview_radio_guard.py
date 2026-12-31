# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the radio guard: every state of its sheet, and the sheets behind it. Also the
invented views they are made of, which the tests use as well."""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Dict, Optional

from core.adapters import NO_EAR
from core.radio import guard_words as words
from core.radio.parts import NO_BOARD, SILENT, Answer
from core.radio.words import signal_word
from display import radio_guard as guard
from display.model import Job, Model, RadioNow
from display.overlays import Message
from display.pages import Layout
from display.radio_parts import RADIO, RadioSheet
from display.sheets import Sheet

NOW = 1773497240.0                          # display.preview.NOW: 14 March 2026, 14:07:20
MINUTE, HOUR = 60.0, 3600.0
BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True, "fault": ""}
UNPLUGGED = {**BOARD, "open": False, "talking": False, "why": NO_BOARD}
FAULT = ("The board has too little free memory for the radio addition now. The box tries again "
         "every minute.")
NOT_RUNNING = "The dashboard is not running, and the radio features run in it."


# --------------------------------------------------------------------------- #
# invented data, in the shape that core/radio/part_guard.py has
# --------------------------------------------------------------------------- #
def device(n: int, name: str, ip: str = "", rssi: Optional[int] = -58, **more) -> dict:
    """``rssi`` None: not heard now, last three hours ago."""
    mac = f"00:00:5E:00:53:{n:02X}"
    now = rssi is not None
    return {"mac": mac, "key": mac.lower(), "name": name, "kind": "", "ip": ip, "maker": "",
            "known": True, "new": False, "joined": None, "near": "", "rssi": rssi,
            "signal": signal_word(rssi), "now": now, "first": None,
            "last": None if now else NOW - 3.2 * HOUR, **more}


def stranger(n: int = 0x21, first: float = NOW - 10.9 * HOUR, maker: str = "Espressif",
             **more) -> dict:
    return device(n, **{"name": f"{maker} device" if maker else "Unidentified device",
                        "maker": maker, "rssi": -61, "known": False, "new": True, "joined": True,
                        "first": first, **more})


def gap(why: str, begun: float, length: Optional[float] = None) -> dict:
    """``begun``: seconds before now."""
    return {"from": NOW - begun, "to": None if length is None else NOW - begun + length,
            "why": why, "words": words.gap(why)}


CAMERA = device(0x40, "Camera", "192.0.2.40", maker="Hikvision", kind="Camera")
LAMP = device(0x34, "Desk light", "192.0.2.60", -71)
QUIET = [device(0x41, "Garden sensor", "192.0.2.41", None),
         device(0x42, "Lamp", "192.0.2.42", None, last=NOW - 19 * HOUR)]
HOME = [CAMERA, LAMP, device(0x43, "Office PC", "192.168.178.234", -49), *QUIET]
EVIL = [device(0x50, "<script>alert(1)</script> a very long name \U0001F642", "192.0.2.90"),
        device(0x51, "شبكة المختبر", "192.0.2.91", -83),
        device(0x52, "Camera above the back door of the shop", "192.168.178.234", None,
               maker="Shenzhen Example Electronics Technology Company Limited")]
GAPS = [gap("pi", 4 * HOUR, 130), gap("engine", 13 * HOUR, 7 * MINUTE),
        gap("off", 39 * HOUR, 12 * MINUTE)]
NONE = {"attack": 0, "own": 0, "gone": 0, "unclear": 0, "last": None}
DEAF = {"devices": [], "devices_now": None, "hidden_now": None, "neighbours_now": None}


def view(name: str = "listening", state: str = "ok", level: str = "good", *,
         said: Optional[dict] = None, **more) -> dict:
    """What the engine shows in the state ``name`` of guard_words.STATES."""
    return {**words.state(name, **{"devices": "17 devices", "new": "1 new device", "why": "",
                                   "own": 11, "channel": 6, "hours": 4, **(said or {})}),
            "state": state, "level": level, "at": NOW, "on": True, "mode": "full",
            "since": NOW - 4 * HOUR + 130, "by": "", "channel": 6, "own_channel": 6,
            "right_channel": True, "net": "Lab-WiFi", "heard_day": .99,
            "begun": NOW - 40 * 24 * HOUR, "gaps": GAPS, "learned_h": None, "devices": HOME,
            "devices_now": 17, "hidden_now": 2, "new_now": 0, "crowd": False,
            "neighbours_now": 40, "more": False, "frames_s": None, "alarms_day": NONE, **more}


def far(on: bool = True, **more) -> dict:
    """The stick for 5 GHz, as ``core/radio/guard_far.shown`` tells it."""
    return {"on": on, "state": "on" if on else "none", "channel": 36 if on else None,
            "said": "The stick for 5 GHz listens on channel 36." if on else NO_EAR["5"],
            "since": NOW - 2 * HOUR if on else None, "begun": NOW - 48 * HOUR, "heard_day": .97,
            "gaps": [{**gap("scan", 9 * HOUR, 30 * MINUTE), "words": words.gap("scan", "5")}],
            "learned_h": None, **more}


def news(*new: dict, **more) -> dict:
    return view("new", level="note", said={"new": words.many(len(new), "new device")},
                devices=[*new, *HOME], new_now=len(new), **more)


def basic(why: str = words.NOT_INSTALLED, **more) -> dict:
    return view("basic", level="note", said={"why": why}, **{
        **DEAF, "mode": "basic", "frames_s": 69, "alarms_day": None, **more})


def deaf(name: str, begun: float, why: str, **more) -> dict:
    return view(name, "unavailable", **{
        **DEAF, "level": "warn", "said": {"why": SILENT}, "since": NOW - begun,
        "gaps": [gap(why, begun), *GAPS], **more})


STATES: Dict[str, dict] = {
    "listening": view(),
    "new": news(stranger()),
    "new-unnamed": news(stranger(maker="", first=NOW - 40 * HOUR)),
    "new-long-maker": news(stranger(maker="Shenzhen Example Electronics", first=NOW - 40 * HOUR)),
    "new-3": news(stranger(), stranger(0x22, NOW - 20 * HOUR), stranger(0x23, NOW - 50 * HOUR)),
    "crowd": view("crowd", level="note", crowd=True, new_now=3, devices=[
        stranger(), stranger(0x22), stranger(0x23), *HOME]),
    "attack": view(alarms_day={**NONE, "attack": 1, "unclear": 2, "last": NOW - 10.9 * HOUR}),
    "attack-and-new": news(stranger(), alarms_day={**NONE, "attack": 2, "last": NOW - 20 * HOUR}),
    "unclear": view(alarms_day={**NONE, "unclear": 2}),
    "not-judged": view(alarms_day=None, devices_now=128, heard_day=.12, net="<img src=x onerror>",
                       channel=11, gaps=[gap("engine", 24 * HOUR, 21 * HOUR)]),
    "no-gap": view(heard_day=1.0, gaps=[], neighbours_now=1),
    "first-hour": view("learning", "learning", "note", said={"hours": 0}, heard_day=None,
                       learned_h=0, begun=NOW - 20 * MINUTE, gaps=[], alarms_day=None,
                       devices=[], devices_now=0, hidden_now=0, neighbours_now=0),
    "learning": view("learning", "learning", "note", learned_h=4, begun=NOW - 4.5 * HOUR,
                     heard_day=1.0, gaps=[]),
    "still-learns": view(level="note", why=words.STILL_LEARNS),
    "elsewhere": view(level="note", why=words.ELSEWHERE.format(channel=11), own_channel=6),
    "nobody": view("nobody", level="note", devices=QUIET, devices_now=0, hidden_now=0),
    "basic": basic(),
    "basic-fault": basic(FAULT),
    "basic-other-version": basic("The radio addition on the board belongs to another version of "
                                 "Sentinel. Install it again."),
    "basic-switching": basic(words.SWITCHING, frames_s=None),
    "off": view("off", "off", "none", on=False, by="panel", since=NOW - 40 * MINUTE,
                gaps=[gap("off", 40 * MINUTE), *GAPS], alarms_day=None, **DEAF),
    "off-long-ago": view("off", "off", "none", on=False, by="dashboard", since=NOW - 50 * HOUR,
                         gaps=[gap("off", 50 * HOUR)], alarms_day=None, **{
                             **DEAF, "devices": [stranger()], "new_now": 1}),
    "silent": deaf("silent", 5 * MINUTE, "silent", heard_day=.98),
    "no-board": deaf("no_board", 5 * MINUTE, "closed", said={"why": NO_BOARD}),
    "no-link": deaf("not_connected", 5 * MINUTE, "other", level="none", said={
        "why": "The ESP bridge is switched off. Switch it on in the dashboard: page ESP."}),
    "hears-nothing": deaf("nothing", 40 * MINUTE, "nothing", heard_day=.95),
    "wrong-channel": deaf("channel", 87 * MINUTE, "channel", heard_day=.93, own_channel=11,
                          right_channel=False),
    "unheard": deaf("unheard", 30 * MINUTE, "unheard", heard_day=.97, own_channel=None,
                    right_channel=None),
    "starting": view("starting", "waiting", "none", since=None, heard_day=1.0,
                     alarms_day=None, mode="basic", **DEAF),
    "which": view("which", "waiting", "note", since=None, net="", own_channel=None,
                  right_channel=None, **DEAF),
    "5ghz": view(far=far(), not_heard=words.not_heard(("2.4", "5")), devices=[
        {**CAMERA, "band": "5"}, LAMP, *QUIET]),
    "5ghz-learns": view(level="note", why=words.STILL_LEARNS_5,
                        far=far(learned_h=3, gaps=[], begun=NOW - 3 * HOUR, heard_day=1.0)),
    "5ghz-gone": view(level="note", why=words.MISSED_5.format(why=NO_EAR["5"]), far=far(
        False, gaps=[{**gap("no_stick", 3 * HOUR), "words": words.gap("no_stick", "5")}])),
    "only-5ghz": view(level="note", why=words.ONLY_5.format(why=NO_BOARD), begun=None,
                      heard_day=None, gaps=[], channel=None, alarms_day=None, far=far(),
                      not_heard=words.not_heard(("5",))),
}
BOARDS = {"no-board": UNPLUGGED, "only-5ghz": UNPLUGGED,
          "basic-fault": {**BOARD, "addition": True, "fault": FAULT},
          "silent": {**BOARD, "talking": False},
          "no-link": {**UNPLUGGED, "why": "The ESP bridge is switched off."}}
# As the engine and its client show it when the feature itself cannot say anything.
BROKEN = {"state": "error", "level": "warn", "headline": "Not working", "at": NOW,
          "why": "Something went wrong here. It is tried again in a minute."}


def radio(v: dict, board: Optional[dict] = None, **parts_: dict) -> RadioNow:
    return RadioNow(True, "", board or BOARD, {guard.KEY: v, **parts_}, {})


# --------------------------------------------------------------------------- #
# the pictures
# --------------------------------------------------------------------------- #
def add(show, over) -> None:
    from display.preview import CLOCK, MODEL

    def model(v: dict, board: Optional[dict] = None, **more) -> Model:
        return replace(MODEL, radio=radio(v, board), **more)

    def down(make: Callable[[], Sheet], m: Model, presses: int = 99) -> Callable[[], Sheet]:
        """The sheet after so many presses of DOWN, by default at its end."""
        def scrolled() -> Sheet:
            sheet = make()
            layout = Layout(sheet.blocks(m, CLOCK))
            for _ in range(presses):
                layout.move(sheet.view, 1)
            return sheet
        return scrolled

    def first(asked: str = "") -> Callable[[], Sheet]:
        def sheet() -> Sheet:
            part = guard.GuardPanel()
            part.asked, part.until = asked, float("inf")
            return RadioSheet(part)
        return sheet
    part = RADIO[guard.KEY]
    for name, v in STATES.items():
        m = model(v, BOARDS.get(name))
        over(f"guard-{name}", first(), m)
        over(f"guard-{name}-end", down(first(), m), m)
    for name in ("listening", "new", "silent"):
        show(f"radio-guard-{name}", "radio", model(STATES[name], BOARDS.get(name)))
    middle = model(STATES["listening"])
    over("guard-listening-middle", down(first(), middle, 3), middle)
    over("guard-first-look", first(), model({f: STATES["listening"][f] for f in (
        "state", "why", "headline", "level")}))
    over("guard-broken", first(), model(BROKEN))
    over("guard-not-running", first(), model({**BROKEN, "state": "unavailable", "level": "none",
                                              "why": NOT_RUNNING}))
    read_only = model(STATES["listening"], readonly=True)
    over("guard-read-only-end", down(first(), read_only), read_only)
    over("guard-turning-on", first("on"), model(STATES["off"]))
    over("guard-trying-again", first("on"), model(STATES["basic-fault"], BOARDS["basic-fault"]))
    over("guard-turning-off", down(first("off"), middle, 3), middle)

    def heard(v: dict) -> None:
        over(f"guard-heard-{name}", lambda: guard.HeardSheet(part), model(v))
        over(f"guard-heard-{name}-end", down(lambda: guard.HeardSheet(part), model(v)), model(v))
    for name, v in (("now", news(stranger(), devices_now=6)),
                    ("hostile", view(devices=EVIL, devices_now=3, hidden_now=1, more=True)),
                    ("nobody", STATES["nobody"])):
        heard(v)
    for name in ("first-hour", "silent"):
        over(f"guard-heard-{name}", lambda: guard.HeardSheet(part), model(STATES[name]))
    for name in ("new-3", "crowd"):
        over(f"guard-list-{name}", lambda: guard.NewSheet(part), model(STATES[name]))

    for name, d in (("camera", CAMERA), ("quiet", QUIET[0]), ("html", EVIL[0]),
                    ("arabic", EVIL[1]), ("long", EVIL[2])):
        m = model(view(devices=[d]))
        over(f"guard-device-{name}", lambda d=d: guard.DeviceSheet(d["mac"]), m)
        if name == "long":
            over("guard-device-long-end", down(lambda: guard.DeviceSheet(EVIL[2]["mac"]), m), m)
    for name in ("5ghz", "5ghz-learns", "5ghz-gone"):
        over(f"guard-far-{name}", guard.FarSheet, model(STATES[name]))
    over("guard-device-5ghz", lambda: guard.DeviceSheet(CAMERA["mac"]), model(STATES["5ghz"]))
    over("guard-device-gone", lambda: guard.DeviceSheet("gone"), model(view()))

    questions = {
        "yes": stranger(), "near": stranger(near="Lamp"),
        "unknown": stranger(maker="", joined=None, first=NOW - 40 * HOUR, rssi=-84),
        "long": stranger(maker="Shenzhen Example Electronics"),
        "answered": {**CAMERA, "name": "hall lamp"}}
    for name, d in questions.items():
        m = model(view(devices=[d]))

        def sheet(d=d) -> Sheet:
            return guard.NewDeviceSheet(part, d["mac"])
        over(f"guard-new-{name}", sheet, m)
        if d["new"]:
            over(f"guard-new-{name}-end", down(sheet, m), m)
    new = model(STATES["new"])
    mac = stranger()["mac"]

    def saving() -> Sheet:
        sheet = guard.NewDeviceSheet(part, mac)
        sheet.saving = True
        return sheet
    over("guard-new-saving", saving, new)
    over("guard-new-read-only", lambda: guard.NewDeviceSheet(part, mac), replace(
        new, readonly=True))
    over("guard-what-is-it", lambda: guard.NewDeviceSheet(part, mac).what())
    over("guard-what-is-it-end", down(lambda: guard.NewDeviceSheet(part, mac).what(), new), new)
    over("guard-saved", lambda: guard.saved(words.named("Lamp 2"), True))
    over("guard-saved-unnamed", lambda: guard.saved(words.KNOWN, False))
    over("guard-not-saved", lambda: Message(part.title, (Answer(False, words.NOT_SAVED).words,)))
    over("guard-not-ours", lambda: guard.NotOursSheet(mac), new)

    many = model(view(gaps=[gap("channel", 87 * MINUTE), *GAPS, *(
        gap(why, 50 * HOUR + i * 5 * HOUR, 75 + 1000 * i) for i, why in enumerate(
            [*words.GAPS] * 3))]))
    over("guard-gaps", guard.GapsSheet, many)
    over("guard-gaps-end", down(guard.GapsSheet, many), many)
    over("guard-turn-off", lambda: guard.TurnOffSheet(part), middle)
    over("guard-turn-off-holding", lambda: guard.TurnOffSheet(part), middle, held=.6)
    over("guard-turn-off-busy", lambda: guard.TurnOffSheet(part), replace(
        middle, job=Job("scan", 0.0)))
    over("guard-turn-off-late", lambda: guard.TurnOffSheet(part), model(STATES["off"]))
