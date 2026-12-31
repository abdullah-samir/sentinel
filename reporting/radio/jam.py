# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The block "Jamming alarm" of a report: was the Wi-Fi disturbed while the scan ran, or since
the last one, and how long did the box listen? ``blue.jam_check`` wrote the record, with
``core/radio/jam_run.py``; the sentences are those of ``core/radio/jam_words.py``, so the report
says the same as the panel and the page.

"Nothing noticed" is never good news here (the level is "none"): it is said only of the time in
which an alarm was possible, and beside it stands how long the box listened. A run file can be
damaged or made by hand, so every value is checked.
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

from core import bands
from core.radio import jam_far_words as far_words, jam_words as words
from core.radio.files import number

SAY = words.REPORT
# The same in every report: together.py puts them at the end, or says them for all.
LIMITS, COMMON = (*words.NOTES[1:3], far_words.NO_ENERGY), (words.NOTES[0], words.NOTES[3])
SPELLS_MAX = 20
SHORT = 60                                 # seconds of silence, or of listening, that say little
LATEST = 4e9                               # epoch seconds (the year 2096): later is no date
LONGEST = 366 * 86400.0


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    until = _time(data.get("until"))
    spells = _spells(data, until)
    level, lead = _lead(data, until, spells, run)
    trouble, far = _trouble(data), _far(data)
    if far:
        lead = f"{lead} {far[1]}".strip()
        level = far[0] if far[0] == "warn" and level == "none" else level
    return {
        "title": "Jamming alarm", "level": level, "lead": lead,
        "facts": _facts(data, until),
        "columns": ["When", "How long", "What it was", "During this scan"] if spells else [],
        "rows": [[words.clock(s["from"], until), _length(s), words.STATES[s["verdict"]][2],
                  "yes" if s["in_run"] else "no"] for s in spells],
        "notes": [*(words.NOTES[1:] if far else words.NOTES), far_words.NO_ENERGY if far else "",
                  _text(data.get("not_measured")),
                  trouble if trouble not in lead else ""]}


def _lead(data: dict, until: Optional[float], spells: List[dict],
          run: dict) -> Tuple[str, str]:
    """(level, what to say first). Whoever did not listen, did not know yet what is usual here,
    or could not have raised an alarm cannot say that nothing happened while the scan ran: so
    these come before that."""
    disturbed, silent, off = (_seconds(data.get(k)) for k in ("disturbed_s", "silent_s", "off_s"))
    quiet = _time(data.get("quiet_since"))
    if disturbed > 0:
        return "bad", SAY["during"].format(took=words.took(disturbed))
    least = SHORT if quiet else 1          # what still lasts is told however short it is
    if silent >= least:
        return "warn", SAY["silent"].format(took=words.took(silent))
    if off >= least:
        return "warn", SAY["off"].format(took=words.took(off))
    earlier = sum(s["verdict"] in words.CAUSE for s in spells)       # none of them fell into it
    level, (learned, need) = "warn" if earlier else "none", _hours(data)
    if _nobody(data, until):
        return level, f"{SAY['nobody']} {_trouble(data)}".strip()
    if learned < need:
        return level, SAY["learning"].format(n=learned, need=need)
    if _text(data.get("hindered")):
        return level, _text(data["hindered"])
    before = sum(s["to"] - s["from"] for s in spells if s["verdict"] == "unclear")
    if earlier:
        said = SAY["before"].format(n=words.times(earlier))
    elif before >= SHORT:
        level, said = "warn", SAY["silent_before"].format(took=words.took(before))
    elif quiet and until:
        began = _time(data.get("began")) or until
        said = SAY["part" if quiet > began + SHORT else "nothing"].format(
            at=words.clock(max(quiet, _time(data.get("since")) or quiet), until))
    else:
        return level, f"{SAY['nobody']} {_trouble(data)}".strip()
    if _busy_band(run) and not any(s["in_run"] for s in spells):
        said += " " + SAY["energy"]        # else two parts of one report contradict each other
    return level, said


def _far(data: dict) -> Optional[Tuple[str, str]]:
    """(level, a sentence) about 5 GHz; None when nobody ever listened there. What was not heard
    cannot be called quiet, and what was not learned yet cannot be compared."""
    far, say = data.get("far"), far_words.REPORT
    if not isinstance(far, dict):
        return None
    silent, reserved, before = (_seconds(far.get(k)) for k in ("silent_s", "reserved_s",
                                                               "before_s"))
    channel, (learned, need) = far.get("channel"), _hours(far)
    if reserved > 0:
        return "warn", say["reserved"].format(took=words.took(reserved))
    if silent > 0:
        return "warn", say["silent"].format(took=words.took(silent))
    if before >= SHORT:
        return "warn", say["silent_before"].format(took=words.took(before))
    if _listened(far)[0] < 10:
        return "none", say["nobody"]
    if learned < need or not _time(far.get("quiet_since")):
        return "none", say["learning"]
    return "none", say["nothing"].format(ch=channel) if bands.band(channel) == "5" else ""


def _trouble(data: dict) -> str:
    """What kept the alarm from working. That it rests during a scan is no trouble."""
    return "" if data.get("state") in ("ok", "learning", "waiting") else _text(data.get("why"))


def _nobody(data: dict, until: Optional[float]) -> bool:
    """Was the board heard for less than a minute? A scan of half a minute that was listened to
    from begin to end counts as listened to."""
    began, heard = _time(data.get("began")), _listened(data)[0]
    lasted = until - began if until and began else SHORT
    return heard < min(SHORT, lasted / 2)


def _busy_band(run: dict) -> bool:
    """Has the sensor's step reported a busy band? It says itself that this may be a jammer."""
    found = run.get("findings")
    return any(isinstance(f, dict) and f.get("type") == "rf_wideband_activity"
               for f in (found if isinstance(found, list) else ()))


def _facts(data: dict, until: Optional[float]) -> List[Tuple[str, Any]]:
    channel, since = int(_number(data.get("channel"))), _time(data.get("since"))
    now, all_ = _listened(data)
    listened = f"{words.took(now)} of this scan" if now else "not during this scan"
    if until and since:
        listened += f", {words.took(all_)} in all since {words.clock(since, until)}"
    learned, need = _hours(data)
    signs = [s for s in _list(data.get("signs")) if isinstance(s, dict)]
    return [("Listened", listened),
            ("Channel", channel if 1 <= channel <= 14 else ""),
            ("Listened on 5 GHz", _far_heard(data)),
            *((_text(s.get("name")), f"{_text(s.get('text'))} {_text(s.get('usual'))}".strip())
              for s in signs[:len(words.SIGNS)]),
            ("Learned here", f"{min(learned, need)} of {need} h" if need else ""),
            ("Steps that ran meanwhile",
             ", ".join(filter(None, map(_text, _list(data.get("steps"))[:SPELLS_MAX]))))]


def _far_heard(data: dict) -> str:
    """How long, and on which channel."""
    far = data.get("far")
    if not isinstance(far, dict):
        return ""
    now, channel = _listened(far)[0], far.get("channel")
    return (f"{words.took(now)} of this scan" if now else "not during this scan") + (
        f", channel {channel}" if now and bands.band(channel) == "5" else "")


def _length(spell: dict) -> str:
    """ "5 min", "5 min so far" when it went on at the end of the scan, "5 min or more" when the
    box did not hear its end."""
    seconds = spell["to"] - spell["from"]
    if spell["lasts"]:
        return f"{words.took(seconds, spell['again'])} so far"
    if spell["cut"]:
        return "not known" if seconds < 60 else f"{words.took(seconds)} or more"
    return words.took(seconds, spell["again"])


# --------------------------------------------------------------------------- #
# what the file says, checked
# --------------------------------------------------------------------------- #
def _spells(data: dict, until: Optional[float]) -> List[dict]:
    """The disturbances and silences, the newest first. (The record has them the other way
    round, and never more than so many.)"""
    out = []
    for s in _list(data.get("spells"))[-SPELLS_MAX:] if until else ():
        if not isinstance(s, dict) or s.get("verdict") not in _VERDICTS:
            continue
        began, end = _time(s.get("from")), _time(s.get("to"))
        if began and end and began <= end:
            out.append({"from": began, "to": end, "verdict": s["verdict"],
                        **{k: s.get(k) is True for k in ("cut", "lasts", "in_run", "again")}})
    return sorted(out, key=lambda s: -s["from"])


_VERDICTS = [*words.CAUSE, "router_off", "unclear"]


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value[:300] if isinstance(value, str) else ""


def _number(value: Any) -> float:
    try:
        return number(value, 0.0)
    except OverflowError:                  # JSON allows whole numbers of hundreds of digits
        return 0.0


def _time(value: Any) -> Optional[float]:
    at = _number(value)
    return at if 0 < at < LATEST else None


def _seconds(value: Any) -> float:
    return max(0.0, min(LONGEST, _number(value)))


def _hours(data: dict) -> Tuple[int, int]:
    """(learned, needed): whole hours."""
    return tuple(int(max(0, min(9999, _number(data.get(k))))) for k in ("learned_h", "need_h"))


def _listened(data: dict) -> Tuple[float, float]:
    """Seconds: (in this scan, since the last one)."""
    pair = _list(data.get("listened_s"))
    return (_seconds(pair[0]), _seconds(pair[1])) if len(pair) == 2 else (0.0, 0.0)
