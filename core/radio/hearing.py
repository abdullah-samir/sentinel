# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What an ear's silence is worth, and the words for it. Pure: no clock, no files.

A router calls "I am here" about ten times a second (a beacon), whether anybody uses it or not.
The share of these calls that an ear heard is the one number that says how good its silence is.
They are slow and easy to hear, so the share is the best case. Every place that writes "nothing
was heard" asks :func:`said` or :func:`can_say_nothing_heard` first, so that no two places
differ. Hearing only ever changes sentences that say "nothing": never an alarm.
"""
from __future__ import annotations

import math
import time
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from core.radio import band

WELL, HALF, HARDLY = 80, 50, 10            # of 100 calls
MIN_SECONDS = 60.0                         # on the channel; less does not even fix the share
MIN_COVER = 0.5                            # of the time that the sentence is about

FLOOR = 0.2                                # the quietest tenth of the channels is so busy:
#                                            strong signals everywhere
APART, BUSY = 0.25, 0.1                    # the two modules differ so much, in blocks of 5 MHz,
#                                            while at least one is busier than this
RATE_ROWS = 36                             # rows of the diary (six hours) before "usual" counts
DEAF_AFTER, OTHER_HEARS = 3, 10            # sweeps in a row in which a small radio had no hit,
#                                            while the other one had some on so many channels
_MEANS = ", so this means something"


def of_100(share) -> Optional[int]:
    """The share as calls of 100, None when it was not measured or cannot be true (more than
    were sent). Never 100 when one was lost, never 0 when one was heard."""
    if isinstance(share, bool) or not isinstance(share, (int, float)) or not 0 <= share <= 1.02:
        return None
    s = min(1.0, float(share))
    n = round(100 * s)
    return 99 if n == 100 and s < 1 else 1 if n == 0 and s > 0 else n


def words(share: Optional[float]) -> str:
    n = of_100(share)
    return ("Not measured" if n is None else "Hears well" if n >= WELL else
            "Misses some" if n >= HALF else "Hears badly" if n >= HARDLY else
            "Hears almost nothing")


def headline(share: Optional[float]) -> str:
    n = of_100(share)
    return words(share) if n is None or n < HARDLY else f"{words(share)}: {n}\u00a0of\u00a0100"


def level(share: Optional[float]) -> str:
    """good | note | warn | none. Never "bad": red is for attacks, and a deaf ear is a job for
    the owner, not a danger."""
    n = of_100(share)
    return "none" if n is None else "good" if n >= WELL else "note" if n >= HALF else "warn"


def meaning(share: Optional[float]) -> str:
    """What "No alarm" is worth where this share was heard."""
    n = of_100(share)
    return "" if n is None else "\u201cNo alarm\u201d means " + (
        "something here." if n >= WELL else "less here." if n >= HALF else
        "little here." if n >= HARDLY else "nothing.")


def about(share: Optional[float]) -> str:
    """For an estimate from a few seconds: "about 8 of 10"."""
    n = of_100(share)
    return "" if n is None else f"about {max(int(n > 0), round(n / 10))} of 10"


def can_say_nothing_heard(share: Optional[float], seconds: Optional[float],
                          window: Optional[float] = None) -> Optional[bool]:
    """May "nothing was heard" be written? True, False, or None: the share was not measured.

    Half is the border because losses can come in one piece: an ear that is deaf half of the
    time hears a single short event with a chance of one half. ``seconds``: how long it
    listened on that channel. ``window``: the seconds the sentence is about, if longer."""
    heard_for = _seconds(seconds)
    if heard_for < MIN_SECONDS or (window and heard_for < MIN_COVER * window):
        return False
    n = of_100(share)
    return None if n is None else n >= HALF


def nothing_heard(what: str, share: Optional[float], seconds: Optional[float],
                  channel: Optional[int] = None, window: Optional[float] = None,
                  ear: str = "big antenna") -> str:
    """The whole sentence for a result without a hit; ``what``: "Wi-Fi attack"."""
    on = f" on channel {channel}" if channel else ""
    n, heard_for = of_100(share), _seconds(seconds)
    may = can_say_nothing_heard(share, seconds, window)
    if may:
        return f"No {what} was heard{on} in {span(heard_for)}. The {ear} " + (
            f"heard {n} of 100 calls of your router{_MEANS}." if n >= WELL
            else f"missed {100 - n} of 100 calls of your router: a short one can have been "
            "missed.")
    if may is None:
        return (f"No {what} was heard{on} in {span(heard_for)}. How much the {ear} misses was "
                "not measured.")
    whether = f"to say whether there was a {what}"
    if heard_for < MIN_SECONDS:
        return f"We listened for only {span(heard_for)}{on}. That is too short {whether}."
    if window and heard_for < MIN_COVER * window:
        return f"We listened for only {span(heard_for)} of {span(window)}{on}. " \
               f"That is too short {whether}."
    few = f"only {n} of 100 calls" if n >= HARDLY else "almost no call"
    return f"We could not hear well enough {whether}: {few} of your router " \
           f"{'were' if n >= HARDLY else 'was'} heard."


def said(record: Optional[dict], what: str = "Wi-Fi attack"
         ) -> Optional[Tuple[Optional[bool], str]]:
    """From ``stats["radio"]["ears"]`` of a run or the live view: (True: the calm words may
    stand; None: only without a green sign; False: not at all, and the sentence that belongs
    there). It speaks for the ear that watched for attacks, never for another one. None as a
    whole: there is no record, or no step of that scan read the alarms (``alarms_s`` None): the
    caller keeps the words it had before."""
    if not isinstance(record, dict) or not isinstance(record.get("ears"), list) \
            or record.get("alarms_s", 0) is None:
        return None
    ear = _watching(record)
    nobody = f"so nobody can say whether there was a {what}."
    if ear is None:
        return False, f"The big antenna did not listen, {nobody}"
    if ear.get("state") == "unavailable":
        return False, f"The big antenna is not listening now, {nobody}"
    if ear.get("seconds") is None:             # it listens, only its calls are not counted
        return None, "How much the big antenna misses is not known."
    seconds = _seconds(ear["seconds"])
    if "alarms_s" in record:                   # counted longer than its alarms were read
        seconds = min(seconds, _seconds(record["alarms_s"]))
    window = _seconds(record.get("until")) - _seconds(record.get("since"))
    args = ear.get("share"), seconds
    may = can_say_nothing_heard(*args, window)
    sentence = nothing_heard(what, *args, ear.get("channel"), window)
    hole = ear.get("worst")
    low = of_100(hole.get("share")) if isinstance(hole, dict) else None
    if may and low is not None and low < HALF:
        may, sentence = None, (f"{sentence} Except from {clock(hole.get('from'))} to "
                               f"{clock(hole.get('to'))}: then we could not hear well enough "
                               "to say.")
    if may and ear.get("weaker"):              # every call is heard, but distant devices are lost
        may, sentence = None, f"{sentence.replace(_MEANS, '')} {ear['weaker']}"
    return may, sentence


def shown(record: Optional[dict], what: str = "Wi-Fi attack") -> Optional[Tuple[str, str]]:
    """The colour that goes with :func:`said`, for every place that shows one: "well" (green),
    "open" (no colour), "bad" (amber: it was measured for a minute or more that over half is
    missed), and the sentence. None: how well the big antenna hears is not known, or it did not
    listen; the caller keeps its own words."""
    told = said(record, what)
    ear = _watching(record) if told else None
    seconds = _seconds(ear.get("seconds")) if ear else 0.0
    if not seconds:
        return None
    n = of_100(ear.get("share"))
    bad = told[0] is False and n is not None and n < HALF and seconds >= MIN_SECONDS
    return "well" if told[0] else "bad" if bad else "open", told[1]


def _watching(record: dict) -> Optional[dict]:
    """The row of the ear that watched for attacks."""
    return next((e for e in record["ears"] if isinstance(e, dict)
                 and e.get("key") == (record.get("watched") or "board")), None)


# --- the two small radios ----------------------------------------------------------------- #
class Sweep(NamedTuple):
    """``believe`` None: it cannot be judged. ``kind``: ok | none | narrow | one | deaf | differ |
    everywhere (the box itself, most likely) | disturbed (a real one, see jam) | unclear."""
    believe: Optional[bool]
    kind: str
    words: str


_EVERYWHERE = "The small radios hear strong signals everywhere"


def sweep(frames: Sequence[dict], beacons: Optional[float] = None,
          frames_s: Optional[float] = None,
          usual: Optional[Tuple[float, float]] = None) -> Sweep:
    """May these sweeps (``scan_result``, taken while the radios were at rest) be believed?
    Strong signals on every channel have two causes: a real disturbance, or something at the
    box itself. The Wi-Fi ear beside them decides: only a real one takes the router's calls
    away. ``beacons``: their share in the minutes around; without it the Wi-Fi frames a second
    (``frames_s``) against their ``usual`` range (:func:`usual_rate`)."""
    read = [s for s in map(band.read, frames) if s]
    whole = [s for s in read if s.whole]
    if not whole:
        return Sweep(None, "narrow", "They listened to a few channels only.") if read else \
            Sweep(False, "none", "The small radios do not answer. Check their wires.")
    silent = sorted({m.id for s in whole for m in s.modules if not m.ok})
    if silent:
        return Sweep(None, "one", f"Small radio {silent[0]} does not answer. Check its wires.")
    quiet = deaf([b for b in map(busy, whole) if tells(b)])
    if quiet is not None:
        return Sweep(None, "deaf", f"Small radio {quiet} hears nothing. Check its antenna.")
    each = _joined(whole)
    if len(each) == 2:
        a, b = map(_blocks, each)
        apart = sum(abs(x - y) for x, y in zip(a, b)) / len(a)
        if max(sum(a), sum(b)) / len(a) >= BUSY and apart >= APART:
            return Sweep(False, "differ", "The small radios do not agree, so what they show is "
                                          "not used now.")
    both = sorted(sum(m[mhz] for m in each) / len(each) for mhz in each[0])
    if both[len(both) // 10] < FLOOR:
        return Sweep(True, "ok", "They notice strong signals and cannot count.")
    n = of_100(beacons)
    if n is not None:
        as_ever = True if n >= WELL else False if n < HALF else None
    elif frames_s is not None and usual is not None:
        as_ever = True if frames_s >= usual[0] else False if frames_s < usual[0] / 2 else None
    else:
        as_ever = None
    if as_ever:
        return Sweep(False, "everywhere", f"{_EVERYWHERE}, but the Wi-Fi works as always. What "
                                          "they show is not used now.")
    if as_ever is None:
        return Sweep(None, "unclear", f"{_EVERYWHERE}. Whether that is true cannot be told now.")
    return Sweep(True, "disturbed", f"{_EVERYWHERE}. See Jamming alarm.")


def busy(read: Optional[band.Sweep]) -> Dict[int, int]:
    """Radio -> channels with hits; {} unless the sweep was whole and both radios worked."""
    return {m.id: sum(share > 0 for share in m.shares.values()) for m in read.modules} \
        if read and read.whole and len(read.working) == len(read.modules) == 2 else {}


def tells(channels: Dict[int, int]) -> bool:
    """Can this sweep show that a small radio is deaf, or that none is? Not a quiet band."""
    return bool(channels) and (max(channels.values()) >= OTHER_HEARS or all(channels.values()))


def deaf(sweeps: Sequence[Dict[int, int]]) -> Optional[int]:
    """The small radio that had no hit in the last sweeps (each :func:`busy` and
    :func:`tells`). It answers like a sound one; only its silence beside it gives it away."""
    last = sweeps[-DEAF_AFTER:]
    return next((n for n in last[-1] if not any(s.get(n, 1) for s in last)), None) \
        if len(last) == DEAF_AFTER else None


def _joined(sweeps: Sequence[band.Sweep]) -> List[Dict[int, float]]:
    """Per module the average share of each channel that every one of these sweeps covered."""
    covered = set.intersection(*(set(s.covered) for s in sweeps))
    looks = sum(s.passes for s in sweeps)
    ids = sorted({m.id for s in sweeps for m in s.modules})
    return [{mhz: sum(m.shares.get(mhz, 0.0) * s.passes for s in sweeps for m in s.modules
                      if m.id == i) / looks for mhz in sorted(covered)} for i in ids]


def _blocks(shares: Dict[int, float]) -> List[float]:
    out: Dict[int, List[float]] = {}
    for mhz, share in shares.items():
        out.setdefault(mhz // 5, []).append(share)
    return [sum(v) / len(v) for v in out.values() if len(v) >= 3]


def usual_rate(diary: Sequence[dict]) -> Optional[Tuple[float, float]]:
    """The usual range of Wi-Fi frames a second, from the rows of the last day
    (``history.diary``): one in twenty is below, one in twenty above. None under six hours."""
    rates = sorted(r["frames"] / r["heard_s"] for r in diary
                   if r.get("heard_s", 0) >= 300 and not r.get("carried"))
    if len(rates) < RATE_ROWS:
        return None
    return rates[len(rates) // 20], rates[-1 - len(rates) // 20]


# --- words for time ------------------------------------------------------------------------ #
def _seconds(value) -> float:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    return max(0.0, float(value)) if ok else 0.0


def span(seconds) -> str:
    s = int(_seconds(seconds))
    return f"{s} seconds" if s < 120 else f"{s // 60} minutes" if s < 7200 else \
        f"{s // 3600} hours"


def clock(at) -> str:
    """The time of day of an epoch, on the box's clock."""
    return time.strftime("%H:%M", time.localtime(_seconds(at)))
