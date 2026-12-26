# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What was on the air while a scan ran, in its report: one sentence with what it probably was,
and a table of how sure that is and where it lay. The names come from the record
(``plugins/ml/air_recogniser.py``) as the live picture shows them; here they are only put into
sentences."""
from __future__ import annotations

from typing import List, Optional

from core.radio import air_words
from core.radio.files import number

_LIES_OVER = {
    "oven": "What looks like a microwave oven lies over the channel of your Wi-Fi, so devices "
            "may have answered late or not at all.",
    "steady": "A steady signal lies over the channel of your Wi-Fi, so devices may have "
              "answered late or not at all."}
_STRONG = "Only strong, near senders show, and only on 2.4 GHz."
_KIND = "The names tell the kind of sender, never which device."
_ELSEWHERE = "How busy each channel was is in the part “2.4 GHz radio sensor”."
LIMITS = (_STRONG, _KIND)                  # the same in every report: together.py


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    why = str(data.get("why") or "")
    if data.get("state") != "ok":
        return {"lead": why}
    labels = [x for x in data.get("labels") or () if isinstance(x, dict)]
    looks, seconds = (int(number(data.get(k), 0)) for k in ("looks", "seconds"))
    about = "about 1 second" if seconds == 1 else f"about {seconds} seconds"
    return {"level": "note" if data.get("level") not in (None, "none") else "none",
            "lead": _lead(data, labels, looks, seconds, why),
            "facts": [("Looked", f"{looks} times within {seconds} seconds" if looks
                       else f"{_long_looks(data)}, {about} in all"),
                      ("Names from", _names_from(str(data.get("by") or "")) if labels else "")],
            "columns": ["What it may be", "How sure", "Where"],
            "rows": [[x.get("name"), x.get("sure"), air_words.where(x)]
                     for x in labels],
            # with one silent radio the names stand in the lead, and the doubt about them here
            "notes": [str(data.get("note") or ""),
                      why if looks and data.get("reason") == "one" else "", _STRONG,
                      _KIND if labels else "", _ELSEWHERE if _has_bars(run) else ""]}


def _lead(data: dict, labels: List[dict], looks: int, seconds: int, why: str) -> str:
    first = (f"While this scan ran, the box looked at the 2.4 GHz band {looks} times within "
             f"{seconds} seconds")
    refused = data.get("reason") not in ("", "one", None)
    names = ", ".join(str(x.get("name")) + (f" ({x['sure']})" if x.get("sure") else "")
                      for x in labels)
    nothing = "strong signals that it cannot name" if data.get("signals") else "nothing strong"
    if not looks:                              # only the long sweeps of another step
        return why if refused else \
            f"{why} The box heard {names or nothing}.".strip()
    if refused:
        return f"{first}. {why}"
    if not labels:
        return f"{first} and heard {nothing}."
    over = _LIES_OVER.get(str(data.get("disturber")), "")
    return f"{first}. What it heard: {names}. {over}".strip()


def _long_looks(data: dict) -> str:
    sums = int(number(data.get("sums"), 1))
    return f"{sums} long looks" if sums > 1 else "one long look"


def _names_from(by: str) -> str:
    model = by.partition(" and model ")[2]
    return f"fixed rules, and a model that was trained on {model}" if model else "fixed rules"


def _has_bars(run: dict) -> bool:
    stats = run.get("stats")
    rf = stats.get("rf") if isinstance(stats, dict) else None
    return isinstance(rf, dict) and bool(rf.get("wifi_channels"))
