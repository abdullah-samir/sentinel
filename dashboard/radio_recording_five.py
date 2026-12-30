# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of the live picture on 5 GHz, for the dashboard: the same questions as
``radio_recording`` answers for 2.4 GHz, with the same names, so that ``app.py`` only has to ask
the right one of the two.

There is much less in them: how much of the time was in use at each visit to a channel, how wide,
and by which of the own devices. So the page has a picture, a table and the sentences of
``air_five_study``, and nothing that would have to be guessed. No script: the picture is an image.
"""
from __future__ import annotations

import base64
import csv
import io
import logging
from datetime import timedelta
from typing import Any, Dict, Iterator, List, Optional

from core import bands
from core.hardware.base import HardwareMissing
from core.radio import air_five_record, air_five_words as words, air_record, air_study, files
from core.radio.air_five import WIDTHS
from core.radio.protocol import text, whole
from dashboard import radio_recording as base

log = logging.getLogger("sentinel.dashboard.radio")

PAGE, FILE = "recording_five.html", "recording_five_file.html"


# --------------------------------------------------------------------------- the page
def page(config, id_: str, against: str = "") -> Optional[Dict[str, Any]]:
    rec = air_record.load(config, id_)
    if rec is None or rec["band"] != "5":
        return None
    line = air_record.shown(config, id_) or {}
    return {"rec": about(rec), "state": line.get("state", "studying"), "failed": line.get("line"),
            "study": study(air_record.study_of(config, id_), rec["own_channel"]),
            "others": base.others(config, id_, "5"), "against": against,
            "compared": compared(config, rec, against) if against else None}


def about(rec: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": rec["id"], "name": rec["name"], "title": rec["name"] or base.recorded(rec["id"]),
            "when": base.recorded(rec["id"], long=True), "long": base.lasted(rec["seconds"]),
            "own": rec["own_channel"], "note": rec["note"], "visits": len(rec["visits"]),
            "pauses": [{"from": base.clock(a / 1000), "to": base.clock(b / 1000)}
                       for a, b in rec["pauses"]]}


def study(got: Any, own: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """The study as the templates print it; None as long as there is none."""
    if not isinstance(got, dict) or got.get("band") != "5":
        return None
    return {"sentence": text(got.get("sentence"), 300), "more": base._lines(got.get("more"), 12),
            "bars": _bars(got.get("channels"), own), "who": _who(got.get("who"))}


def _bars(got: Any, own: Optional[int]) -> Optional[Dict[str, Any]]:
    """One line for each channel. The bar has its layers: how wide were the frames?"""
    rows = []
    for x in base._rows(got, 40):
        channel, busy = whole(x.get("channel")), base._part(x.get("busy"))
        shares = x.get("shares") if isinstance(x.get("shares"), list) else []
        if bands.band(channel) != "5" or busy is None or len(shares) != len(WIDTHS):
            continue
        names = [n for name in (x.get("own") if isinstance(x.get("own"), list) else [])[:5]
                 if (n := text(name, 40))]
        rows.append({"channel": channel, "busy": busy, "own": channel == own,
                     "shares": [base._part(s) or 0.0 for s in shares],
                     "words": words.percent(busy), "more": x.get("more") is True,
                     "worst": words.percent(base._part(x.get("worst")) or 0.0),
                     "points": words.network({"own": names, "others": whole(x.get("others"))})})
    if not rows:
        return None
    top = base.scale(max(r["busy"] for r in rows))
    for r in rows:
        at, r["layers"] = 0.0, []
        for i in (3, 2, 1, 0):                 # the widest first, as in the picture
            wide = min(100 - at, 100 * r["shares"][i] / top)
            if wide > 0:
                r["layers"].append({"x": round(at, 1), "wide": round(wide, 1), "tone": i})
            at += wide
    return {"rows": rows, "top": base.percent(top)}


def _who(got: Any) -> List[Dict[str, Any]]:
    rows = [{"name": name, "share": share, "words": words.percent(share),
             "where": f"{channel}" + (f", {wide} MHz" if wide else "")}
            for x in base._rows(got, 50)
            if (name := text(x.get("name"), 60))
            and (share := base._part(x.get("share"))) is not None
            and bands.band(channel := whole(x.get("channel"))) == "5"
            and (wide := whole(x.get("width"))) in (None, *WIDTHS)]
    rows = [r for r in rows if r["share"] >= .01] or rows[:5]      # the rest is only a long list
    top = max((r["share"] for r in rows), default=0) or 1.0
    for r in rows:
        r["wide"] = round(100 * r["share"] / top, 1)
    return rows


def compared(config, rec: Dict[str, Any], other_id: str) -> Optional[Dict[str, Any]]:
    """Beside another one of 5 GHz, the older one first; None when that cannot be read or is one of
    2.4 GHz: the two bands are measured in different ways."""
    other = air_record.load(config, other_id) if other_id != rec["id"] else None
    if other is None or other["band"] != "5":
        return None
    first, second = sorted((rec, other), key=lambda r: (r["at"], r["id"]))
    return base.beside(air_study.compare(first, second), first, second, rec,
                       lambda ch: bands.band(ch) == "5", words.percent)


# --------------------------------------------------------------------------- downloads
def everything(rec: Dict[str, Any], found: Any) -> bytes:
    return files.dumps({"about": {
        "visits": "One visit of the adapter to a channel: [milliseconds from the start, channel, "
                  "how many milliseconds it took, number of the round, microseconds in use by "
                  "frames of [20, 40, 80, 160] MHz, frames, unreadable ones, answers to frames "
                  "that were not heard, how many such frames, [[sender, frames, microseconds, "
                  "widest]]].",
        "senders": "The own devices and access points. All others are one sender without a name.",
        "networks": "[channel, own names, how many others, how wide]"},
        "recording": rec, "study": found})


def spreadsheet(rec: Dict[str, Any], _found: Any = None) -> Iterator[str]:
    """One line for each visit."""
    out = io.StringIO()
    write = csv.writer(out)
    write.writerow(["Seconds", "Time", "Round", "Channel", "Listened (ms)", "In use (%)",
                    *(f"With {w} MHz (%)" for w in WIDTHS), "Frames", "Unreadable frames"])
    begun = base._time(rec["id"])
    for v in air_five_record.visits(rec):
        took = max(1e-3, v.seconds)
        shares = [min(100.0, round(us / 1e4 / took, 2)) for us in v.us]
        when = (begun + timedelta(seconds=v.began)).isoformat(" ", "milliseconds")
        write.writerow([round(v.began, 3), when, v.round, v.channel, round(1000 * took),
                        min(100.0, round(sum(shares), 2)), *shares, v.frames, v.unread])
    yield out.getvalue()


def picture(rec: Dict[str, Any], found: Any, inside: bool = False) -> bytes:
    try:
        from dashboard import radio_picture_five    # Pillow, as in radio_recording
    except HardwareMissing as e:
        log.warning("no picture of a recording: %s", e)
        return b""
    said = (study(found) or {}).get("sentence", "")
    head = (rec["name"] or "Live picture of the air, 5 GHz",
            f"5 GHz, {base.recorded(rec['id'], long=True)}, {base.lasted(rec['seconds'])}")
    return radio_picture_five.draw(rec, "" if inside else said, None if inside else head, inside)


def study_page(rec: Dict[str, Any], found: Any) -> Dict[str, Any]:
    return {"rec": about(rec), "study": study(found, rec["own_channel"]),
            "image": base64.b64encode(picture(rec, found, inside=True)).decode("ascii")}


__all__ = ["FILE", "PAGE", "about", "compared", "everything", "page", "picture",
           "spreadsheet", "study", "study_page"]
