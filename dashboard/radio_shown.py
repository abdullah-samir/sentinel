# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the pages beside ``/radio`` show of the radio features: the bar, the tile of the
overview, a device's page, the ESP page, Health, the launcher.

Every page asks here and none reads a feature's view by itself, so two pages cannot differ.
Pure functions: ``live`` is ``dashboard.radio.snapshot``, plain data comes out. Nothing raises,
whatever a view holds, and while no engine runs the answer is empty: then every page looks as it
did without the radio features. The sentences are the features' own.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence

from core.radio import NAMES, hearing, heat, reach_words, verdicts, words
from core.radio.doors_words import day
from core.radio.files import number
from core.radio.protocol import address, degrees, text, whole
from dashboard.radio import NOT_RUNNING

DAY = 86400.0
_TILE = ("proof", "jam", "doors", "guard", "ears")     # whose warning the tile may show
_HARDLY = ("strong", "reserved", "unclear")            # jam: hardly any Wi-Fi is heard
JAM_OVER_S = 600.0                                      # so long after it the ears are not blamed
DISTURBED_S = 60                                       # a scan was disturbed from here on
MORE = {"jam": "Devices on Wi-Fi may be cut off."}


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _rows(value: Any) -> List[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _parts(live: Any) -> dict:
    return _dict(live.get("parts")) if isinstance(live, dict) and live.get("running") is True \
        else {}


def view(live: Any, key: str) -> dict:
    """What a feature shows now; {} when nothing runs."""
    return _dict(_parts(live).get(key))


def warmth(live: Any) -> Optional[dict]:
    """How warm the chip of the sensor board is: ``{"c", "text", "level"}``, the level "ok", "warm"
    or "hot". None when nobody knows: then no page shows anything of it."""
    board = _dict(live.get("board")) if isinstance(live, dict) and live.get("running") is True \
        else {}
    c = degrees(board.get("temp"))
    return None if c is None else {"c": c, "text": f"{c} \u00b0C", "level": heat.level(c)}


def _link(key: str) -> str:
    return "/radar" if key == "motion" else f"/radio#radio-{key}"


def _line(value: Any, limit: int = 300) -> str:
    return text(value, limit)


# --------------------------------------------------------------------------- #
# the bar on every page
# --------------------------------------------------------------------------- #
def alarm(live: Any, now: float) -> Optional[dict]:
    """The one bar on every page: an attack, or the radio is disturbed. Nothing else is worth
    a red bar; the tile of the overview has the rest."""
    found = next((a for a in words.alarms(_parts(live), now) if a.kind in ("attack", "jam")), None)
    return found and {"key": found.part, "title": found.title, "since": found.since or None,
                      "until": found.until, "more": MORE.get(found.kind, ""),
                      "href": _link(found.part)}


# --------------------------------------------------------------------------- #
# the tile of the overview
# --------------------------------------------------------------------------- #
def tile(live: Any) -> Optional[dict]:
    """``{"n", "word", "line", "level", "href"}``: how many devices are on the Wi-Fi now, and
    the one line that matters most."""
    guard = view(live, "guard")
    if not guard:
        return None
    n = whole(guard.get("devices_now"))
    word = _line(guard.get("word"), 40).lower() or "not known"
    out = {"n": n, "word": f"{NAMES['guard']}: {word}" if n is None else "heard on your Wi-Fi",
           "level": "", "href": _link("guard")}
    warnings = [(k, v) for k in _TILE if _warns(live, k, v := view(live, k))]
    worst = next((w for w in warnings if w[1]["level"] == "bad"), next(iter(warnings), None))
    if worst:
        # Red is for the three things that words.alarms calls bad, amber for the rest.
        red = any(a.part == worst[0] and a.level == "bad"
                  for a in words.alarms(_parts(live), number(live.get("at"), 0.0)))
        return {**out, "line": _line(worst[1].get("headline"), 80),
                "level": "bad" if red else "warn", "href": _link(worst[0])}
    here = whole(view(live, "rollcall").get("missing_n")) or 0
    if here:
        return {**out, "href": _link("rollcall"), "line":
                f"{here} {'was' if here == 1 else 'were'} heard but did not answer the last scan"}
    return {**out, "line": _listened(live, "Listened") or _line(guard.get("headline"), 80)}


def _warns(live: Any, key: str, v: dict) -> bool:
    """``needs_look``, but one cause is told once: during a disturbance, and shortly after it, the
    big antenna hears badly because of that, and nobody should go and check its plug."""
    if not words.needs_look(key, v):
        return False
    jam = view(live, "jam")
    ended = number(_dict(jam.get("last_alarm")).get("to"))
    return key != "ears" or not (jam.get("level") == "bad" or ended is not None
                                 and 0 <= number(live.get("at"), 0.0) - ended < JAM_OVER_S)


def _listened(live: Any, verb: str) -> str:
    """"Listened 23 of the last 24 hours", "" when that is not known or it began today."""
    guard = view(live, "guard")
    share, begun = number(guard.get("heard_day")), number(guard.get("begun"))
    at = number(live.get("at"), 0.0) if isinstance(live, dict) else 0.0
    if share is None or begun is None or at - begun < DAY:
        return ""
    return f"{verb} {int(24 * min(1.0, max(0.0, share)))} of the last 24 hours"


# --------------------------------------------------------------------------- #
# a device
# --------------------------------------------------------------------------- #
def findable(live: Any) -> FrozenSet[str]:
    """The keys of the devices that Find it can look for."""
    return frozenset(d["key"].lower() for d in _rows(view(live, "find").get("candidates"))
                     if isinstance(d.get("key"), str) and d["key"])


def on_air(live: Any) -> Dict[str, str]:
    """Key of a device of the address book that is on the Wi-Fi now -> how strong it is heard."""
    return {d["key"].lower(): _line(d.get("signal"), 20) or "heard"
            for d in _rows(view(live, "guard").get("devices"))
            if d.get("now") is True and d.get("known") is True and isinstance(d.get("key"), str)}


def about(live: Any, dev: Mapping[str, Any], place: str = "") -> List[dict]:
    """What the radio adds to the page of a device: ``[{"label", "text", "href", "link"}]``. Only
    what is known: that a device was not heard says nothing about it, so it is not written."""
    key = str(dev.get("key") or "").lower()
    lines = [_now(live, key, dev.get("state") != "here"), _door(live, key),
             _in_its_name(live, dev), _weak(live, place)]
    return [{"href": "", "link": "", **line} for line in lines if line]


def _now(live: Any, key: str, away: bool) -> Optional[dict]:
    signal = on_air(live).get(key)
    if not signal:
        return None
    return {"label": "Wi-Fi now", "text": (
        "The last scan did not find it, but its radio was heard a moment ago, so it is switched "
        "on and in range.") if away else "On your Wi-Fi now" + (
        f", signal {signal}." if signal != "heard" else ".")}


def _door(live: Any, key: str) -> Optional[dict]:
    door = next((d for d in _rows(view(live, "doors").get("doors"))
                 if str(_dict(d.get("device")).get("key") or "").lower() == key), None)
    return door and {"label": "Side door", "text": _line(door.get("title"), 160),
                     "href": f"/radio#door-{_line(door.get('id'), 60)}", "link": "About this"}


def _in_its_name(live: Any, dev: Mapping[str, Any]) -> Optional[dict]:
    proof = view(live, "proof")
    own = {address(m) for m in (dev.get("mac"), *(r.get("key") for r in _rows(dev.get("radios"))))}
    own.discard("")
    case = next((c for c in verdicts.cases(proof.get("incidents")) if c["source"] in own), None)
    router = next(iter(verdicts.cases([proof.get("router")])), None)
    if case is None and (router is None or router["source"] not in own):
        return None
    said = case["words"] if case else "Your router sent these itself. That is normal." \
        if router["verdict"] == verdicts.OWN else router["words"]
    return {"label": "Wi-Fi alarms in its name", "text": said, "href": _link("proof"),
            "link": "Signs and what to do"}


def _weak(live: Any, place: str) -> Optional[dict]:
    walk = _dict(view(live, "reach").get("last"))
    if not place or not walk or place.casefold() not in reach_words.weak_places(walk):
        return None
    at = number(walk.get("end")) or number(walk.get("at"))
    return {"label": "Where it stands", "href": _link("reach"), "link": "Reach test",
            "text": f"{place} is weak in your Wi-Fi" + (f" (walk of {day(at)})." if at else ".")}


# --------------------------------------------------------------------------- #
# the ESP page
# --------------------------------------------------------------------------- #
def esp(live: Any, record: Any = None, home: Any = None) -> Optional[dict]:
    """The Wi-Fi alarms as cases: of this moment (``live``), or of a finished run (``record``:
    ``core.radio.record.of``). None: neither knows anything, so the page stays as it was.

    ``{"cases", "router", "headline", "quiet": {"title", "text", "level"}, "listened"}``;
    ``quiet`` is what to say when there is no case: level "good", "none" or "warn"; None: the
    words of before."""
    if record is not None:
        kept = _dict(_dict(record).get("proof"))
        if not isinstance(kept.get("cases"), list):
            return None
        return {"cases": _dated(kept["cases"]), "router": None, "listened": "",
                "headline": _line(kept.get("headline"), 100) if _rows(kept.get("rows")) else "",
                "quiet": _quiet(_disturbed(record), _dict(record).get("ears"))}
    proof = view(live, "proof")
    if not isinstance(proof.get("incidents"), list):
        return None
    hours = _listened(live, "It listened")
    return {"cases": _dated(proof["incidents"]), "headline": "",
            "router": next(iter(_dated([proof.get("router")])), None),
            "listened": f"{hours}." if hours else "",
            "quiet": _quiet(_hardly(live), view(live, "ears"))}


def _dated(cases: Any) -> List[dict]:
    """The cases, each with ``at``: when it was last heard, as the pages write a time."""
    return [{**c, "at": _iso(c["last"])} for c in verdicts.cases(cases)]


def _iso(epoch: float) -> str:
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError, OSError):
        return ""


def _hardly(live: Any) -> Optional[dict]:
    jam = view(live, "jam")
    return {"title": "Hardly any Wi-Fi is heard now", "text": "So an attack could go unnoticed.",
            "level": "warn"} if jam.get("verdict") in _HARDLY else None


def _disturbed(record: Any) -> Optional[dict]:
    seconds = number(_dict(_dict(record).get("jam")).get("disturbed_s"), 0.0)
    return {"title": "The radio was disturbed during this scan",
            "text": "So an attack could have gone unnoticed.", "level": "warn"} \
        if seconds >= DISTURBED_S else None


def _quiet(disturbed: Optional[dict], ears: Any) -> Optional[dict]:
    if disturbed:
        return disturbed
    told = hearing.shown(ears if isinstance(ears, dict) else None)
    if told is None:
        return None
    colour, sentence = told
    return {"title": {"well": "No attack heard", "bad": "Too weak to say"}.get(colour, ""),
            "text": sentence, "level": {"well": "good", "bad": "warn"}.get(colour, "none")}


def raw(live: Any, frames: Sequence[Mapping[str, Any]], home: Any = None) -> List[tuple]:
    """(words, level) for each raw alarm of the board, ("", "") when nothing can be said."""
    proof = view(live, "proof")
    return [verdicts.of(proof, f, home) for f in frames]


# --------------------------------------------------------------------------- #
# Health and the launcher
# --------------------------------------------------------------------------- #
def services(live: Any, switched_off: bool) -> List[dict]:
    """The rows for Health, shaped like ``health.services``. A missing board is told once, by
    the guard, and movement never: a page that everybody sees must not say who is at home."""
    def row(name: str, label: str, level: str = "", *notes: Any) -> dict:
        return {"name": name, "label": label, "level": level,
                "notes": [n for n in map(_line, notes) if n]}
    if switched_off:
        return [row(NAMES["guard"], "switched off", "", NOT_RUNNING)]
    guard = view(live, "guard")
    if not guard:
        return [row(NAMES["guard"], "not running", "warn", "Restart the dashboard.")]
    state, why = guard.get("state"), guard.get("why")
    if state in ("ok", "learning"):
        hours = _listened(live, "listening,").replace("the last 24 hours", "the last 24 h")
        rows = [row(NAMES["guard"], hours or "listening", "ok" if guard.get("level") not in (
            "warn", "bad") else "warn", why)]
    elif state == "off":
        rows = [row(NAMES["guard"], "switched off", "", why)]
    else:
        head = _line(guard.get("headline"), 80) or "not running"
        rows = [row(NAMES["guard"], head[0].lower() + head[1:],
                    "warn" if guard.get("level") == "warn" else "", why)]
    for key in ("ears", "jam"):
        v = view(live, key)
        if _warns(live, key, v):
            rows.append(row(NAMES[key], _line(v.get("headline"), 80), "warn", v.get("why")))
    now = view(live, "motion").get("now")
    if now not in (None, "off"):
        rows.append(row(NAMES["motion"], "paused" if now == "paused" else "on", "",
                        "Sends small pings to the devices of your network, up to 200 a second in all."))
    return rows


def walking(live: Any) -> bool:
    """Somebody walks with the box for a reach test, which waits while a scan runs."""
    return bool(view(live, "reach").get("running"))


def before_scan(walks: bool, dbm: Optional[int]) -> List[str]:
    """What to know before a scan starts."""
    weak = words.signal_word(dbm) == "weak"
    return [*(["You are walking with the box. The reach test waits until the scan has ended."]
              if walks else []),
            *([f"Your Wi-Fi is weak at this place (\u2212{abs(dbm)} dBm). Devices may be missed: "
               "move the box nearer, or use a cable."] if weak else [])]
