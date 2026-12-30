# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The two pictures of a receipt, as small inline SVG without a program and without a library.

Only the marks are in the SVG, stretched to the width there is; all words and numbers stand
beside it as ordinary text, so they are as large on a phone as on paper. Each mark has two
colours: the class (``.rc1`` to ``.rc8``, see report.html.j2) follows the page, light or dark,
and the attribute is the one for paper, because the PDF writer does not know classes in a
picture. The eight colours are told apart also by colour-blind readers when they lie side by
side; what is beyond them is grey.
"""
from __future__ import annotations

import math
from html import escape
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from reporting.receipt import words
from reporting.receipt.read import Receipt, Silence, Times

INKS = ("#257DE0", "#F47230", "#00B894", "#F2A600", "#EE7FAC", "#008A17", "#6A4CE2", "#EC4647")
GREY = "#8793A8"
BETWEEN = "Between two steps"
_HIGH = 1000                                        # units of a picture's height
_TICKS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 14400, 21600,
          43200, 86400)


def top_of(peak: float) -> float:
    """The number at the top of the scale. The half of it is a round number as well."""
    power = 10.0 ** math.floor(math.log10(peak))
    return next(m * power for m in (1, 2, 4, 6, 8, 10) if m * power >= peak * .999)


def ticks(seconds: int) -> List[dict]:
    """Up to five marks on the line of time, each with its place in percent."""
    step = next((t for t in _TICKS if seconds <= 5 * t), max(86400, math.ceil(seconds / 5)))
    return [{"pct": round(100 * t / seconds, 2), "text": _time(t)}
            for t in range(0, seconds, step) if t <= .93 * seconds]


def _time(t: int) -> str:
    return "0" if not t else f"{t} s" if t < 60 else f"{t // 60} min" if t < 3600 and not t % 60 \
        else f"{t // 60}:{t % 60:02d} min" if t < 3600 else f"{t / 3600:g} h"


# --------------------------------------------------------------------------- packets a second
def inks(r: Receipt) -> Dict[str, int]:
    """The colour of each module that has sent something, 1 to 8 in the order in which they
    ran, 0 for the grey of those that are left over (the ones with the fewest packets)."""
    sent = {name: n for name, n in _by_module(r).items() if n and name}
    most = set(sorted(sent, key=lambda name: -sent[name])[:len(INKS)])
    order = [name for name in sent if name in most]
    return {name: order.index(name) + 1 if name in most else 0 for name in sent}


def _by_module(r: Receipt) -> Dict[str, int]:
    """In the order in which they were first at work. The picture may know one that the list of
    the steps does not have (a check that followed up on something)."""
    out: Dict[str, int] = {}
    t = r.times
    for n, i in zip(t.packets, t.module) if t else ():
        out[t.modules[i]] = out.get(t.modules[i], 0) + n
    return {**out, **dict(r.steps)}


def over_time(r: Receipt, label: Callable[[str], str]) -> Optional[dict]:
    """Packets a second from the first to the last, in the colour of the module at work."""
    t = r.times
    if t is None:
        return None
    colour, rates = inks(r), [n / t.step for n in t.packets]
    top, wide = top_of(max(rates)), len(rates)
    marks = [_area(rates, begin, end, top, colour.get(t.modules[i], 0),
                   label(t.modules[i]) if t.modules[i] else BETWEEN)
             for begin, end, i in _stretches(t)]
    sent = _by_module(r)
    legend = [{"ink": ink, "label": label(name), "n": f"{sent[name]:,}"}
              for name, ink in sorted(colour.items(), key=lambda item: item[1]) if ink]
    grey = [name for name in sent if sent[name] and not colour.get(name)]
    if grey:
        legend.append({"ink": 0, "n": f"{sum(sent[name] for name in grey):,}", "label":
                       f"{len(grey)} others" if len(grey) > 1 else
                       label(grey[0]) if grey[0] else BETWEEN})
    svg = _svg(wide, _HIGH, f"Packets a second over {words.length(wide * t.step)}, at most "
                            f"{_number(max(rates))}", "".join(marks))
    return {"svg": svg, "levels": [_number(top), _number(top / 2), "0"],
            "ticks": ticks(wide * t.step), "legend": legend,
            "quiet": [label(name) for name, n in r.steps if name and not n],
            "average": f"Each step of the picture is the average of {words.length(t.step)}."
                       if t.step > 1 else ""}


def _stretches(t: Times) -> List[Tuple[int, int, int]]:
    """(first step, the one after the last, module) of each time that one module was at work."""
    out: List[Tuple[int, int, int]] = []
    for at, i in enumerate(t.module):
        if out and out[-1][2] == i:
            out[-1] = (out[-1][0], at + 1, i)
        else:
            out.append((at, at + 1, i))
    return out


def _area(rates: Sequence[float], begin: int, end: int, top: float, ink: int, name: str) -> str:
    """The stairs over this stretch, filled down to the ground."""
    if not any(rates[begin:end]):
        return ""
    path, before = [f"M{begin} {_HIGH}"], None
    for at in range(begin, end):
        # what is there at all can be seen
        high = max(8, round(_HIGH * rates[at] / top)) if rates[at] else 0
        if high != before:
            path.append(f"H{at}V{_HIGH - high}")
            before = high
    return (f'<path class="rc{ink}" fill="{INKS[ink - 1] if ink else GREY}" '
            f'd="{"".join(path)}H{end}V{_HIGH}z"><title>{escape(name)}</title></path>')


# --------------------------------------------------------------------------- one that fell silent
def fell_silent(s: Silence) -> Optional[dict]:
    """Two rows of bars on one scale: what it was asked, and what it answered."""
    if len(s.points) < 2:
        return None
    seconds = [p[0] for p in s.points]
    wide = max(1, min(b - a for a, b in zip(seconds, seconds[1:])))
    first, last = seconds[0], seconds[-1] + wide
    top = max(1, *(p[1] for p in s.points), *(p[2] for p in s.points))
    until = min(last, s.seconds if s.back else last)
    lane, gap = 440, 120
    marks = [f'<rect class="rcq" fill="#F2C94C" fill-opacity=".22" x="{max(0, first) - first}" '
             f'y="0" width="{max(0, until - max(0, first))}" height="{2 * lane + gap}"/>']
    for ink, column, ground in ((1, 1, lane), (3, 2, 2 * lane + gap)):
        path = "".join(f"M{p[0] - first} {ground}v-{max(24, round(lane * p[column] / top))}"
                       f"h{wide}V{ground}z" for p in s.points if p[column])
        marks.append(f'<path class="rc{ink}" fill="{INKS[ink - 1]}" d="{path}"/>')
        marks.append(f'<rect class="rcl" fill="#A9B5C9" x="0" y="{ground - 8}" '
                     f'width="{last - first}" height="8"/>')
    span = last - first
    return {"svg": _svg(span, 2 * lane + gap, "What this device was asked, and what it answered",
                        "".join(marks)),
            "from": _before(first), "zero": round(100 * (0 - first) / span, 2) if first < 0 else 0,
            "back": round(100 * until / span + 100 * (0 - first) / span, 2)
            if s.back and s.seconds <= last else None,
            "cut": f"The picture ends after {words.length(last)}."
                   if s.seconds > last + wide else ""}


def _before(first: int) -> str:
    return "" if first >= 0 else "1 min before" if first == -60 else f"{-first} s before"


# --------------------------------------------------------------------------- small things
def _number(n: float) -> str:
    return f"{n:,.0f}" if n >= 10 or n == int(n) else f"{n:.2g}"


def _svg(wide: int, high: int, says: str, marks: str) -> str:
    return (f'<svg viewBox="0 0 {wide} {high}" preserveAspectRatio="none" role="img" '
            f'aria-label="{escape(says)}">{marks}</svg>')
