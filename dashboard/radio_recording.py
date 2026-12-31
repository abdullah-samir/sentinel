# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of the live picture of the air, for the dashboard: what the page of one says, and
what can be downloaded of it.

``core/radio/air_record.py`` keeps them and has checked their contents; ``air_study.py`` has found
the sentences. Here both become what a template prints: everything is looked at once more, for a
study is a file like any other. No web framework in here; the routes are in ``app.py``.

A recording's id begins with the time on the box's own clock. Every place that names a recording
takes the time from there, so page, file name and list never differ by a time zone.

This is about 2.4 GHz. Those of 5 GHz hold something else: ``radio_recording_five.py``.
"""
from __future__ import annotations

import base64
import csv
import io
import logging
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from jinja2.utils import htmlsafe_json_dumps

from core.hardware.base import HardwareMissing
from core.radio import air_record, air_study, files
from core.radio.files import number
from core.radio.protocol import text, whole

log = logging.getLogger("sentinel.dashboard.radio")

DOWNLOADS = (("picture.png", "Picture (PNG)"), ("looks.csv", "Numbers for a spreadsheet (CSV)"),
             ("recording.json", "Everything (JSON)"), ("study.html", "The study as one page"))
PAGE, FILE = "recording.html", "recording_file.html"          # the templates
TYPES = {"picture.png": "image/png", "looks.csv": "text/csv; charset=utf-8",
         "recording.json": "application/json", "study.html": "application/octet-stream"}
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August",
           "September", "October", "November", "December")
_SURE = {"sure": "sure", "likely": "likely", "maybe": "maybe"}
_CHUNK = 500                               # looks of a spreadsheet that are written at once
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


# --------------------------------------------------------------------------- words
def _time(id_: str) -> datetime:
    try:
        return datetime.strptime(id_[:15], "%Y%m%d-%H%M%S")
    except (TypeError, ValueError):
        return datetime(1970, 1, 1)


def recorded(id_: str, long: bool = False) -> str:
    """"26 Dec, 15:10" or "26 December 2026, 15:10"."""
    t = _time(id_)
    month = _MONTHS[t.month - 1]
    return f"{t.day} {month} {t.year}, {t:%H:%M}" if long else f"{t.day} {month[:3]}, {t:%H:%M}"


def clock(seconds: Any) -> str:
    """"1:05" after the beginning of the recording."""
    s = int(number(seconds, 0))
    return f"{s // 60}:{s % 60:02d}"


def lasted(seconds: Any) -> str:
    s = int(number(seconds, 0))
    return f"{s // 60} min" if s and s % 60 == 0 else f"{clock(s)} min"


def percent(share: Any) -> str:
    part = number(share)
    return "\u2013" if part is None else "under 1 %" if 0 < part < .005 else \
        f"{round(100 * part)} %"


def file_name(id_: str, file: str) -> str:
    """"air-2026-12-26-1510.csv"."""
    return f"air-{_time(id_):%Y-%m-%d-%H%M}.{file.rsplit('.', 1)[1]}"


# --------------------------------------------------------------------------- the page
def page(config, id_: str, against: str = "") -> Optional[Dict[str, Any]]:
    """What the page of a recording shows, None when there is no such one. ``against``: the id of
    another one to compare it with."""
    rec = air_record.load(config, id_)
    if rec is None or rec["band"] != "2.4":
        return None
    line = air_record.shown(config, id_) or {}
    kept = air_record.study_of(config, id_)
    return {"rec": about(rec), "state": line.get("state", "studying"), "failed": line.get("line"),
            "study": study(kept, rec["own_channel"]), "against": against,
            "others": others(config, id_, "2.4"),
            "compared": compared(config, rec, against) if against else None,
            "data": htmlsafe_json_dumps({"recording": {**rec, "names": names(rec, kept)},
                                         "study": kept},
                                        separators=(",", ":"))}


def others(config, id_: str, band: str) -> List[Dict[str, str]]:
    """Those that this one can be compared with: only of the same band."""
    return [{"id": r["id"], "title": title(r)} for r in air_record.recordings(config)
            if r["id"] != id_ and r["state"] == "ready" and r["band"] == band]


def title(rec: Dict[str, Any]) -> str:
    when = recorded(rec["id"])
    return f"{rec['name']} ({when})" if rec["name"] else when


def about(rec: Dict[str, Any]) -> Dict[str, Any]:
    fast = number(rec["fast"], 0)
    return {"id": rec["id"], "name": rec["name"], "title": rec["name"] or recorded(rec["id"]),
            "when": recorded(rec["id"], long=True), "long": lasted(rec["seconds"]),
            "own": rec["own_channel"], "note": rec["note"], "looks": len(rec["rows"]),
            "fast": round(fast) if fast >= 1.5 else 0,
            "adapter": (rec["air"] or {}).get("channel"),
            "why_air": (rec["air"] or {}).get("why", ""),
            "pauses": [{"from": clock(a / 1000), "to": clock(b / 1000), "why": why}
                       for a, b, why in rec["pauses"]]}


# --------------------------------------------------------------------------- the study
def _rows(value: Any, most: int) -> List[dict]:
    return [x for x in value[:most] if isinstance(x, dict)] if isinstance(value, list) else []


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _part(value: Any) -> Optional[float]:
    part = number(value)
    return part if part is not None and 0 <= part <= 1 else None


def _places(x: dict) -> Optional[Tuple[int, int]]:
    low, high = whole(x.get("lo")), whole(x.get("hi"))
    return (low, high) if None not in (low, high) and 2400 <= low <= high <= 2483 else None


def study(got: Any, own: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """The study as the templates print it; None as long as there is none."""
    if not isinstance(got, dict):
        return None
    busy = _dict(got.get("busy"))
    calm = _dict(busy.get("calmest"))
    clear = whole(calm.get("channel")) if calm.get("clear") is True else None
    more, words = _lines(got.get("more")), text(calm.get("words"), 400)
    shortest, longest = (number(_dict(got.get("looked")).get(k))
                         for k in ("shortest_s", "longest_s"))
    return {"sentence": text(got.get("sentence"), 300), "more": more,
            "bars": _bars(busy.get("wifi"), own, clear), "calmest": "" if words in more else words,
            "no_repeat": f"Nothing that comes back regularly, every {shortest:g} to {longest:g} "
                         "seconds, stood out from chance." if shortest and longest else
                         "There are too few looks to find something that comes back regularly.",
            "names": _spans(got), "events": _events(got.get("events")),
            "repeats": [{"words": text(x.get("words"), 300), "at": _mhz(_places(x))}
                        for x in _rows(got.get("repeats"), 20) if text(x.get("words"), 300)],
            "heard": _heard(got.get("wifi_heard")), "air": _air(got.get("air"))}


def _lines(got: Any, most: int = 6) -> List[str]:
    return [line for x in got[:most] if (line := text(x, 400))] if isinstance(got, list) else []


def _there(found: Any) -> List[dict]:
    """All that the study has seen come and go: its names, and the times in which something was
    heard all over the band and nobody could tell one sender from another."""
    full = found.get("full") if isinstance(found.get("full"), list) else []
    return _rows(found.get("names"), 500) + [
        {"name": "All over the band", "short": "All over", "from_ms": x[0], "to_ms": x[1],
         "lo": 2400, "hi": 2483} for x in full[:100] if isinstance(x, list) and len(x) == 2]


def names(rec: Dict[str, Any], found: Any) -> List[Dict[str, Any]]:
    """What was there and when, for the band above the picture: as the study has found it over the
    whole recording. Without a study, the names that stood beside the live picture."""
    if not isinstance(_dict(found).get("names"), list):
        return rec["names"]
    end = 1000 * rec["seconds"] + 5000
    return [{"name": name, "short": text(x.get("short"), 30) or name, "sure":
             _SURE.get(x.get("sure"), ""), "from_ms": round(start), "to_ms": round(stop)}
            for x in _there(found)
            if (name := text(x.get("name"), 60))
            and (start := number(x.get("from_ms"))) is not None
            and (stop := number(x.get("to_ms"))) is not None and 0 <= start <= stop <= end]


def scale(most: float) -> float:
    """The end of the scale of some bars: 10, 20, 30, 50 or 100 %."""
    return next((top for top in (.1, .2, .3, .5) if most <= top), 1.0)


def _bars(got: Any, own: Optional[int], calmest: Optional[int]) -> Optional[Dict[str, Any]]:
    rows = [{"channel": ch, "busy": busy, "worst": percent(_part(x.get("worst"))),
             "seconds": percent(_part(x.get("seconds"))), "words": percent(busy),
             "own": ch == own, "calmest": ch == calmest}
            for x in _rows(got, 13)
            if (ch := whole(x.get("channel"))) in range(1, 14)
            and (busy := _part(x.get("busy"))) is not None]
    if not rows:
        return None
    top = scale(max(r["busy"] for r in rows))
    for r in rows:
        r["wide"] = round(100 * r["busy"] / top, 1)
    return {"rows": rows, "top": percent(top)}


def _mhz(places: Optional[Tuple[int, int]]) -> str:
    return "" if places is None else f"{places[0]}-{places[1]}"


def _spans(found: dict) -> List[Dict[str, Any]]:
    """What was there and when: one line for each name, with all its times."""
    lines: Dict[str, Dict[str, Any]] = {}
    for x in _there(found):
        name, start, end = text(x.get("name"), 60), number(x.get("from_ms")), number(x.get("to_ms"))
        if not name or None in (start, end):
            continue
        line = lines.setdefault(name, {"name": name, "sure": "", "times": [],
                                       "at": _mhz(_places(x))})
        line["sure"] = _SURE.get(x.get("sure"), "") or line["sure"]
        line["times"].append(f"{clock(start / 1000)} to {clock(end / 1000)}")
    for line in lines.values():
        more = len(line["times"]) - 6
        line["times"] = ", ".join(line["times"][:6]) + (f" and {more} more times" if more > 0
                                                        else "")
    return list(lines.values())


def _events(got: Any) -> List[Dict[str, Any]]:
    """Their words begin with the time; here it stands in front of them already."""
    return [{"ms": round(ms), "clock": clock(ms / 1000), "at": _mhz(_places(x)),
             "words": words[0].upper() + words[1:]}
            for x in _rows(got, 60)
            if (ms := number(x.get("ms"))) is not None and ms >= 0
            and (words := text(x.get("words"), 300).removeprefix(f"{clock(ms / 1000)}: "))]


def _heard(got: Any) -> str:
    got = _dict(got)
    mean, most, speed = (number(got.get(k)) for k in ("mean", "most", "kb_s"))
    if mean is None:
        return ""
    kicks = whole(got.get("kicks")) or 0
    return (f"The board heard {round(mean):,} Wi-Fi frames a second"
            + (f", {round(most):,} in the busiest one" if most is not None else "")
            + (f", {round(speed):,} KB a second" if speed is not None else "") + "."
            + (f" Disconnect messages among them: {kicks:,}. Routers send some themselves."
               if kicks else ""))


def _air(got: Any) -> Optional[Dict[str, Any]]:
    """Who used the air: own devices by name, all others together."""
    got = _dict(got)
    own = [(text(x.get("name"), 60) or "One of your devices", _part(x.get("share")),
            whole(x.get("frames"))) for x in _rows(got.get("own"), 100)]
    rows = [{"name": name, "share": share, "words": percent(share), "kind": "",
             "frames": f"{frames:,}" if frames is not None else ""}
            for name, share, frames in own if share is not None]
    rows.sort(key=lambda r: -r["share"])
    for key, name, kind in (("others", "Others, not your devices", ""),
                            ("free", "Nobody heard", "rest")):
        if (part := _part(got.get(key))) is not None:
            rows.append({"name": name, "share": part, "words": percent(part), "kind": kind,
                         "frames": ""})
    if not rows:
        return None
    top = max(r["share"] for r in rows) or 1.0
    for r in rows:
        r["wide"] = round(100 * r["share"] / top, 1)
    points = whole(got.get("unknown_points")) or 0
    return {"channel": whole(got.get("channel")), "rows": rows,
            "points": f"{points} access point{'s' if points != 1 else ''} of others "
                      f"{'were' if points != 1 else 'was'} heard on it." if points else ""}


def compared(config, rec: Dict[str, Any], other_id: str) -> Optional[Dict[str, Any]]:
    """This recording beside another one, the older one first; None when that cannot be read."""
    other = air_record.load(config, other_id) if other_id != rec["id"] else None
    if other is None or other["band"] != "2.4":
        return None
    first, second = sorted((rec, other), key=lambda r: (r["at"], r["id"]))
    return beside(air_study.compare(first, second), first, second, rec,
                  lambda channel: channel in range(1, 14))


def beside(got: Any, first: Dict[str, Any], second: Dict[str, Any], this: Dict[str, Any],
           known: Callable[[Any], bool], say: Callable[[Any], str] = percent) -> Dict[str, Any]:
    """What a study has found between two recordings, as the page prints it. ``known``: is this a
    channel of the band? ``say``: how a share is written."""
    got = _dict(got)
    rows = [{"channel": ch, "before": before, "after": after, "clear": x.get("clear") is True,
             "word": ("busier" if after > before else "calmer") if x.get("clear") is True else ""}
            for x in _rows(got.get("wifi"), 40)
            if known(ch := whole(x.get("channel")))
            and None not in (before := _part(x.get("before")), after := _part(x.get("after")))]
    top = scale(max((max(r["before"], r["after"]) for r in rows), default=0))
    for r in rows:
        r["wide"] = [round(100 * r[k] / top, 1) for k in ("before", "after")]
        r["words"] = [say(r[k]) for k in ("before", "after")]
    return {"sentence": text(got.get("sentence"), 300), "rows": rows, "top": percent(top),
            "more": _lines(got.get("more")),
            "names": [title(first), title(second)], "this": 0 if first is this else 1}


# --------------------------------------------------------------------------- downloads
def everything(rec: Dict[str, Any], found: Any) -> bytes:
    """Contents and study as they are, and how to read them."""
    return files.dumps({"about": {
        "rows": "One look of both radios: [milliseconds from the start, radio 1, radio 2]. A "
                "radio's text has either one hexadecimal digit for each four places, the first "
                "place is the highest bit and 1 means that something strong was heard; or, when "
                "it is as long as there are places, for each place in how many of 10 looks.",
        "places": "Place number `first` is 2400 + first MHz, each further one is 1 MHz higher; "
                  "there are `channels` of them.",
        "heard": "[milliseconds, Wi-Fi frames a second, bytes a second, disconnect frames]"},
        "recording": rec, "study": found})


def counts(side: str, places: int) -> Tuple[int, List[int]]:
    """(passes, in how many of them something strong was heard at each place) of one radio's
    part of a row."""
    if len(side) == places:
        return 10, [int(c, 16) for c in side]
    bits = f"{int(side, 16):0{4 * len(side)}b}"
    return 1, [int(b) for b in bits[:places]]


def _cell(words: str) -> str:
    """A spreadsheet takes a text that begins like a formula for one, and would work it out."""
    return f"'{words}" if words.startswith(_FORMULA) else words


def spreadsheet(rec: Dict[str, Any], found: Any = None) -> Iterator[str]:
    """One line for each radio's part of each look, so that the mean of a column is the share of
    the looks. In pieces: ten minutes make some megabytes."""
    there = names(rec, found)
    out = io.StringIO()
    write = csv.writer(out)
    write.writerow(["Seconds", "Time", "Radio", "Looks in this line", "Wi-Fi frames a second",
                    "What it may be",
                    *(f"{2400 + rec['first'] + i} MHz" for i in range(rec["channels"]))])
    heard, at, frames, begun = rec["heard"], 0, "", _time(rec["id"])
    for i, (ms, *sides) in enumerate(rec["rows"], 1):
        while at < len(heard) and heard[at][0] <= ms:
            frames, at = heard[at][1], at + 1
        said = _cell("; ".join(x["name"] for x in there if x["from_ms"] <= ms <= x["to_ms"]))
        when = (begun + timedelta(milliseconds=ms)).isoformat(" ", "milliseconds")
        for radio, side in enumerate(sides, 1):
            if side is not None:
                passes, hits = counts(side, rec["channels"])
                write.writerow([ms / 1000, when, radio, passes, frames, said, *hits])
        if i % _CHUNK == 0:
            yield out.getvalue()
            out.seek(0)
            out.truncate()
    yield out.getvalue()


def picture(rec: Dict[str, Any], found: Any, inside: bool = False) -> bytes:
    """``inside``: for the study as a page: light, and without the words that stand there. Empty
    when Pillow is missing."""
    try:
        from dashboard import radio_picture    # Pillow is only loaded when somebody wants one
    except HardwareMissing as e:
        log.warning("no picture of a recording: %s", e)
        return b""
    said = study(found) or {"sentence": "", "events": []}
    head = (rec["name"] or "Live picture of the air",
            f"{recorded(rec['id'], long=True)}, {lasted(rec['seconds'])}")
    return radio_picture.draw({**rec, "names": names(rec, found)},
                              "" if inside else said["sentence"], None if inside else head,
                              inside, [e["ms"] for e in said["events"]])


def study_page(rec: Dict[str, Any], found: Any) -> Dict[str, Any]:
    """For ``templates/recording_file.html``: one file, with the picture in it."""
    return {"rec": about(rec), "study": study(found, rec["own_channel"]),
            "image": base64.b64encode(picture(rec, found, inside=True)).decode("ascii")}
