# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every state of the feature "Wi-Fi alarms" as the screens get it, for their tests and pictures.
Made with the real words (``core/radio/proof_words.py``) from invented cases::

    from tests.radio.proof_views import NOW, VIEWS
    VIEWS["attack_now"]["incidents"][0]["title"]
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional

from core import deauth
from core.radio import proof_words as words
from core.radio.parts import NO_BOARD, SILENT, complete
from core.radio.proof_incidents import AWAY, DEVICES, DISCONNECT, NAMES, SECOND, Incident, Sum
from tests.radio import simboard as sim

NOW = 1_800_014_700                        # epoch of "now" in all views
_NOW = 100_000.0                           # the same moment on the steady clock
H, MIN = 3600.0, 60.0
LONG = "A network name with 32 letters!!"
ARABIC = "شبكة المختبر الطويلة جدا"
LONG_DEVICE = "a-very-long-host-name-from-the-address-book.lan"

_AROUND = words.Around(_NOW, NOW - _NOW, True, 6, 6, "clear", False,
                       ssid=lambda mac: sim.OWN_NAME,
                       device=lambda mac: {sim.LAMP: "lamp"}.get(mac, ""), since=_NOW - 80 * H)
_OUR = {"compared": 32, "odd": 0, "fitting": 32, "weaker": 1, "broadcast": 0, "one_row": True}
_FORGED = {**_OUR, "odd": 10, "fitting": 22, "weaker": -17, "broadcast": 10}


def _case(id_: int, kind: str, ago: float, long: float, *, over: bool = True, source: str = "",
          count: int = 1, **more: Any) -> Incident:
    first = _NOW - ago
    last = first + long if over else _NOW - 2
    return Incident(id_, kind, source, first, last, count, ended=last if over else None, **more)


def _attack(id_: int, ago: float, long: float = 0.0, over: bool = True, **more: Any) -> Incident:
    at = _NOW - ago + min(ago, 6.0)
    return _case(id_, DISCONNECT, ago, long, over=over, **{
        "source": sim.ROUTER, "count": 412, "verdict": "attack", "level": "bad", "apart": True,
        "signs": [deauth.NUMBERS, deauth.STRENGTH, deauth.EVERYBODY], "judged": _FORGED,
        "checked": (at - 1, at, 32), "by": "board", **more})


def _second(id_: int, ago: float, long: float = 0.0, over: bool = False, **more: Any) -> Incident:
    return _case(id_, SECOND, ago, long, over=over, **{
        "source": sim.TWIN, "count": 640, "ssid": sim.OWN_NAME, "level": "warn", "channel": 11,
        "open": False, "judged": {"beside": False, "own_open": False}, **more})


def _odd(id_: int, ago: float, long: float) -> Incident:
    return _attack(id_, ago, long, verdict="unclear", level="warn", count=38,
                   signs=[deauth.NUMBERS], judged={**_FORGED, "weaker": 1, "broadcast": 0})


def _unclear(id_: int, ago: float, long: float, **more: Any) -> Incident:
    return _case(id_, DISCONNECT, ago, long, count=6, **more)


def _gone(id_: int, ago: float, long: float = 0.0, over: bool = False, **more: Any) -> Incident:
    return _case(id_, AWAY, ago, long, over=over, **{
        "source": sim.ROUTER, "count": 0, "ssid": sim.OWN_NAME, "verdict": "gone",
        "level": "note" if over else "warn", "judged": {"jam": "clear", "copy": False}, **more})


def _router(a: words.Around, *, normal: bool = True, scan: Optional[float] = None,
            alarms: int = 7300, twins: int = 55700, most: str = sim.LAMP, **more: Any) -> dict:
    rows = [Sum(sim.ROUTER, alarms, 900 * normal, 900 * normal, 0, 144, 144 * normal,
                _NOW - 24 * H, _NOW - 4, missed=144 * (not normal))]
    proof = Incident(0, DISCONNECT, sim.ROUTER, _NOW - 41, _NOW - 40, verdict="own", judged=_OUR,
                     checked=(_NOW - 41, _NOW - 40, 32)) if normal else None
    return words.router(rows, proof, scan, most if normal else "", twins, False, a,
                        judging=normal, **more)


def _view(*cases: Incident, a: words.Around = _AROUND, router: Any = _router, heard: float = 23.4,
          hindrance: Optional[dict] = None, why: str = "", cleared: Any = (),
          others: Optional[dict] = None, last: Optional[float] = None) -> dict:
    count = {v: sum(c.verdict == v for c in cases) for v in ("attack", "own", "gone", "unclear")}
    if router is _router and why:
        router = _router(a, normal=False)
    attacks = [c.last for c in cases if c.verdict == "attack"]
    return complete(words.view(
        [words.case(c, a) for c in cases], router(a) if callable(router) else router,
        others={"devices": 25, "networks": 12} if others is None else others,
        cleared=list(cleared), today={**count, "own": 1 if router else 0, "last":
                                      a.epoch(max(attacks)) if attacks else last},
        heard_s=heard * H, hindrance=hindrance or {}, why=why,
        can_clear=any(c.finished for c in cases), a=a), NOW)


def _all() -> Dict[str, dict]:
    silent = replace(_AROUND, talking=False)
    way: Callable[..., dict] = lambda state, why, headline, level: {         # noqa: E731
        "state": state, "why": why, "headline": headline, "level": level}
    on = _attack(17, 192, over=False)
    needs: Dict[str, Any] = {"why": words.NEEDS_ADDITION}
    young = replace(_AROUND, since=_NOW - 5 * MIN)
    several: List[Incident] = [
        _attack(12, 11 * H, 4 * MIN), _second(15, 27 * MIN), _odd(14, 3 * H, 2 * MIN),
        _unclear(11, 5 * H, 2 * MIN), _gone(13, 8 * H, 40.0, over=True)]
    return {
        "quiet": _view(),
        "attack_now": _view(on),
        "attack_over": _view(_attack(12, 34 * H, 4 * MIN)),
        "several": _view(*several, cleared=[_unclear(9, 20 * H, 70.0), _attack(3, 70 * H, 95.0)]),
        "basic": _view(**needs),
        "basic_checked": _view(router=_router(_AROUND, normal=False, scan=_NOW - 40 * MIN),
                               **needs),
        "silent": _view(_attack(12, 30 * MIN, over=False), a=silent, hindrance=way(
            "unavailable", SILENT, "The board is silent", "warn")),
        "wrong_channel": _view(a=replace(_AROUND, own_channel=11), router=None, others={},
                               hindrance={"state": "waiting", **words.wrong_channel(11, 6)}),
        "which": _view(router=None, others={}, hindrance=way(
            "waiting", words.WHICH, "Which Wi-Fi is yours?", "note")),
        "starting": _view(a=young, router=None, others={}, heard=.05),
        "heard_little": _view(hindrance={"state": "ok", **words.heard_little(.31)}),
        "second": _view(_second(15, 27 * MIN)),
        "second_open": _view(_second(15, 27 * MIN, verdict="attack", level="bad", open=True)),
        "copied": _view(_second(16, 9 * MIN, source=sim.ROUTER, verdict="attack", level="bad",
                                how="same_address", channel=6, count=0, open=None,
                                signs=[deauth.CLOCKS, deauth.TOO_MANY])),
        "gone": _view(_gone(18, 5 * MIN)),
        "one_gone": _view(_gone(18, 5 * MIN, level="note",
                                judged={"jam": "clear", "rest": True})),
        "devices": _view(_case(20, DEVICES, 6 * MIN, 0, over=False, source=sim.LAMP, count=600,
                               many=1), others={"devices": 600, "networks": 12}),
        "gone_over": _view(_gone(13, 4 * H, 18 * MIN, over=True, how="restarted")),
        "names": _view(_case(19, NAMES, 6 * MIN, 0, over=False, count=38)),
        "odd": _view(_odd(14, 3 * H, 2 * MIN)),
        "unclear": _view(_unclear(11, 3 * H, 2 * MIN)),
        "scanning": _view(_unclear(11, 4 * MIN, 0, over=False, scan=True),
                          a=replace(_AROUND, scanning=True), **needs),
        "long_names": _view(
            _attack(12, 60 * H, 72 * MIN, count=63_400, ssid=LONG),
            _second(15, 26 * H, ssid=ARABIC), router=_router(replace(
                _AROUND, device=lambda mac: LONG_DEVICE))),
        "cleared": _view(cleared=[_attack(3, 30 * H, 95.0), _unclear(9, 20 * H, 70.0)],
                         last=NOW - 30 * H),
        "fault": complete({"state": "error", "why": "Something went wrong here. It is tried again "
                                                    "in a minute."}, NOW),
        "no_board": _view(router=None, others={}, hindrance=way(
            "unavailable", NO_BOARD, "No sensor board", "warn"))}


VIEWS: Dict[str, dict] = _all()
