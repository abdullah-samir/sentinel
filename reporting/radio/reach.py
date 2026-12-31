# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The block "Reach test": how strong the Wi-Fi was where the scan ran, and the walk through
the rooms that the scan found (``plugins/blue/reach_test.py`` writes the record).

A report shows only what its own scan has kept. So a walk of today never appears in the report
of an older scan, or in one of another house. The sentences come ready-made from
``core/radio/reach_words.py``, so the report says the same as the panel and the page.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from core import ears_words

# The same in every report with a walk: together.py puts them at the end.
LIMITS = ("Only these spots were measured.",
          "A phone or a camera can hear more or less than this box.")


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    here, walk = data.get("here"), data.get("walk")
    if not here and not walk:
        return None
    weak_here = bool(here) and here["word"] == "weak"
    out = {"lead": f"{data['headline']}.{' ' + walk['advice'] if walk else ''}",
           "facts": [("Where this scan ran", f"{here['signal']} dBm, {here['word']} (the box's "
                                             f"own connection{_band(here)})" if here else ""),
                     ("Walk", _when(walk) if walk else ""),
                     ("Network", (walk or here)["network"])]}
    if not walk:
        return out
    more = [(k, title) for k, title in (("five", "5 GHz"), ("big", "Big antenna"))
            if any(s.get(k) for s in walk["spots"])]           # one from before 5 GHz has no value
    return {**out,
            "columns": ["Spot", "Name", "Wi-Fi", "Strength", *(title for _, title in more)],
            "rows": [[s["n"], s["label"], s["word"], s["strength"],
                      *(s.get(k) or "" for k, _ in more)] for s in walk["spots"]],
            "notes": [f"Your Wi-Fi was weak where this scan ran." if weak_here else "",
                      *walk["notes"], *LIMITS]}


def _band(here: dict) -> str:
    """Said only for 5 GHz: a record from before knows none, and 2.4 GHz needs no word."""
    return " at 5 GHz" if here.get("band") == "5" else ""


def _when(walk: dict) -> str:
    """Inside, 25 Dec 2026, 18:04 to 18:11 (3 days before this scan), only 2.4 GHz"""
    heard = [b for b, how in ears_words.of(walk).items() if how != ears_words.NONE]
    on = f"{'' if len(heard) > 1 else 'only '}{' and '.join(heard) or '2.4'} GHz"
    began, end = (datetime.fromtimestamp(walk[k]) for k in ("at", "end"))
    days = walk["days"]
    ago = f" ({days} day{'' if days == 1 else 's'} before this scan)" if days else ""
    return f"{'Outside' if walk['outside'] else 'Inside'}, {began.day} {began:%b %Y, %H:%M} " \
           f"to {end:%H:%M}{ago}, {on}"
