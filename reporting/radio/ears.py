# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How well the box could hear, in the report of a scan: the line that says what "nothing was
heard" is worth, and a table of the ears. The words come from ``core/radio/hearing.py``
and from the record; here they are only put in order."""
from __future__ import annotations

from typing import Any, Optional

from core.radio import hearing
from core.radio.ears_view import dbm
from core.radio.files import number
from reporting import risk

_COUNTED = ("Your router calls “I am here” about ten times a second (beacons). They are easy to "
            "hear, so these numbers are the best case. Fast or distant devices are lost earlier.")
LIMITS = (_COUNTED,)                       # the same in every report: together.py


def view(data: dict, run: dict, extra: dict) -> Optional[dict]:
    rows = data.get("ears")
    ears = [e for e in rows if isinstance(e, dict)] if isinstance(rows, list) else []
    if not ears:
        return None
    board = next((e for e in ears if e.get("key") == "board"), None)
    notes = [_COUNTED] if any(hearing.of_100(e.get("share")) is not None for e in ears) else []
    before, sweep = data.get("before"), data.get("sweep")
    if isinstance(before, dict) and before.get("of100") is not None:
        notes.append(f"In the scan before: {before['of100']} of 100.")
    if isinstance(sweep, dict) and sweep.get("believe") is not True \
            and sweep.get("words") not in [e.get("words") for e in ears]:
        notes.append(sweep.get("words"))
    return {"lead": f"{_lead(data, board, _alarmed(run))} {_on_five(ears)}".strip(),
            "columns": ["Ear", "Heard", "Listened", "Strength", "What it means"],
            "rows": [[e.get("name"), _heard(e), _listened(e), dbm(_whole(e.get("signal"))),
                      e.get("words")] for e in ears],
            "notes": notes}


def _alarmed(run: dict) -> bool:
    """Does the scan report something that happened on the air? What the engine has rated
    "info" it has explained."""
    findings = run.get("findings")
    return any(risk.finding_class(f) == "wireless" and risk.finding_weight(f.get("severity"))
               and f.get("type") not in risk.NEARBY_WIFI_TYPES
               for f in (findings if isinstance(findings, list) else ()))


def _lead(data: dict, board: Optional[dict], alarmed: bool) -> str:
    """``alarmed``: this scan reports something that was heard on the air. Then nothing here
    may sound as if it had not, and bad hearing only means that there can be more."""
    why = str(data.get("why") or "")
    if board is None:
        return why
    n, listened = hearing.of_100(board.get("share")), _listened(board)
    if n is None:                       # elsewhere the reason stands alone and names the ear
        why = why.replace("the big antenna missed", "it missed")
        return f"The big antenna listened for {listened}. {why}"
    near = " Put the box nearer to the router and scan again." if n < hearing.HALF else ""
    said = hearing.said(data)
    if said is None and not alarmed:
        return f"The big antenna heard {n} of 100 calls of your router in {listened}. This scan " \
               f"did not read its alarms.{near}"
    if alarmed:
        more = " There can have been more than this scan reports." if n < hearing.WELL else ""
        return f"The big antenna heard {n} of 100 calls of your router in {listened}.{more}{near}"
    return f"{said[1]}{near}"


def _on_five(ears: list) -> str:
    """One sentence for the other band, where an ear counted along."""
    n = next((hearing.of_100(e.get("share")) for e in ears if e.get("key") == "far"), None)
    if n is None:
        return ""
    return f"On 5\u00a0GHz the stick heard {n} of 100." + (
        "" if n >= hearing.HALF else " What happened there may be missing in this report.")


def _heard(e: dict) -> str:
    share, heard, wanted = e.get("share"), _whole(e.get("heard")), _whole(e.get("wanted"))
    n = hearing.of_100(share)
    if n is None:
        return "not counted"
    if e.get("about"):
        return hearing.about(share)
    return f"{n} of 100" + (f" ({heard:,} of {wanted:,})" if heard is not None and wanted else "")


def _listened(e: dict) -> str:
    asked = _whole(e.get("asked"))
    if asked:
        return "asked once" if asked == 1 else f"asked {asked} times"
    if number(e.get("seconds")) is None:
        return ""
    on = _whole(e.get("channel"))
    return hearing.span(e["seconds"]) + (f" on channel {on}" if on else "")


def _whole(value: Any) -> Optional[int]:
    n = number(value)
    return None if n is None else round(n)
