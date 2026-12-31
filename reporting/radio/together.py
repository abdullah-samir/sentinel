# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The blocks of the section "Radio" beside each other: in which order, and what is said once.

Every feature writes its block as if it stood alone (:mod:`reporting.radio`), so each one tells
how long and on which channel it listened, which band it did not hear, and that the addition
to the board is missing. Here the finished blocks are put together. What several of them say
moves to the top, what is the same in every report to the end. Nothing is dropped unless the
place that keeps it is there.
"""
from __future__ import annotations

import importlib
import re
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from core import bands, ears_words
from core.radio import hearing, verdicts
from core.radio.files import number
from core.radio.words import needs_look

# First whether something was going on and whether we could have heard it, then the devices,
# then the place.
ORDER = ("proof", "jam", "ears", "doors", "rollcall", "guard", "reach", "air", "find")
NEEDS = "Needs the radio addition on the board"
TOP = ("What the box heard on {bands}, from where it stood.{channel} Not heard does not mean not "
       "there.")
WITHOUT = ("The radio addition was not on the board. So alarms were counted but not checked, "
           "nobody on your Wi-Fi was named, and how well the big antenna hears is not known. "
           "deploy/esp-guard/README.md says how to add it.")
UNTRIED = ("The checks for attacks and disturbances were tried only with made-up signals so far, "
           "never with real ones.")
_LABELS = {("proof", "In the name of your devices"): "Alarms in the name of your devices",
           ("proof", "Other networks"): "Alarms about other networks"}


def arrange(blocks: List[Dict[str, Any]], records: Mapping[str, dict]) -> Dict[str, Any]:
    """``{"top": [sentence], "blocks": [block], "limits": [(title, sentences)]}``. ``blocks``
    from :func:`reporting.radio.sections`, ``records`` from :func:`core.radio.record.of`. Each
    block gets ``look``: it needs somebody's eyes, so it stands first and is never folded."""
    have = {b["key"] for b in blocks}
    channel, without = _channel(records), _without(records)
    out, limits = [], []
    for b in sorted(({**b, "look": _look(b, records)} for b in blocks), key=_place):
        key = b["key"]
        standing, common = _said(key, "LIMITS"), _said(key, "COMMON")
        notes = [n for n in b["notes"] if n not in common
                 and not (without and n.startswith(NEEDS))]
        small = [n for n in notes if n in standing]
        if small:
            limits.append((b["title"], " ".join(small)))
        gone = _told_elsewhere(b, records, have, channel) if len(blocks) > 1 else set()
        out.append({**b, "notes": [n for n in notes if n not in standing],
                    "facts": [(_LABELS.get((key, k), k), v) for k, v in b["facts"]
                              if k not in gone]})
    top = []
    if have - {"find", "reach"}:               # these two are not about listening
        far = any(ears_words.of(r)["5"] == ears_words.LISTENED for r in records.values())
        where = f" The board listened on channel {channel}" if channel else ""
        stick = _far_channel(records) if far else None
        if stick:
            where = f"{where}, the stick for 5 GHz on channel {stick}" if where else \
                f" The stick for 5 GHz listened on channel {stick}"
        top.append(TOP.format(bands="2.4 and 5 GHz" if far else "2.4 GHz",
                              channel=f"{where}." if where else ""))
    if without:
        top.append(WITHOUT)
    if have & {"proof", "jam"}:
        top.append(UNTRIED)
    return {"top": top, "blocks": out, "limits": limits}


# The findings that tell the news of a block. When one stands among the top risks, the line for
# managers does not say it again.
_NEWS = {"proof": ("deauth_flood_src", "deauth_flood_aggregate", "evil_twin",
                   "wireless_alert", "radio_attack"),
         "jam": ("radio_jam",), "doors": ("own_device_hotspot",),
         "guard": ("radio_attack", "radio_new_device"), "rollcall": ("radio_new_device",)}


def for_managers(told: Mapping[str, Any], records: Mapping[str, dict], run: dict,
                 top_risks: List[dict]) -> Optional[Dict[str, Any]]:
    """The one line about radio in the executive summary: ``{"text", "warn"}``, or None when
    there is nothing that a reader without time must know. ``told`` from :func:`arrange`."""
    blocks = {b["key"]: b for b in told["blocks"]}
    said = {r.get("type") for r in top_risks}
    for b in told["blocks"]:
        if b["look"] and b["lead"] and not said & set(_NEWS.get(b["key"], ())):
            return {"text": _first(b["lead"]), "warn": True}
    ears, proof = records.get("ears", {}), records.get("proof", {})
    shown = hearing.shown(ears)
    if shown and shown[0] == "bad" and not verdicts.attacked(run, proof):
        return {"text": shown[1], "warn": True}
    if "rollcall" in blocks:
        from reporting.radio import rollcall      # each feature's file is loaded on its own
        if rollcall.silent(records.get("rollcall", {}), run):
            return {"text": _first(blocks["rollcall"]["lead"]), "warn": False}
    if shown and shown[0] == "well" and _calm(proof):
        return {"text": f"No attack on your Wi-Fi was heard in {hearing.span(proof['heard_s'])}, "
                        "and the box heard well.", "warn": False}
    return None


def _calm(proof: Mapping[str, Any]) -> bool:
    """Did the board listen for attacks, with nothing left that nobody has checked?"""
    rows = proof.get("rows")
    return _heard(proof) and proof.get("addition") is True \
        and not verdicts.cases(proof.get("cases")) \
        and all(isinstance(r, dict) and r.get("verdict") == verdicts.OWN
                for r in (rows if isinstance(rows, list) else ()))


def _first(text: str) -> str:
    """The first sentence."""
    return re.split(r"(?<=[.])\s+(?=[A-Z0-9])", text, maxsplit=1)[0]


def _look(block: Mapping[str, Any], records: Mapping[str, dict]) -> bool:
    """A block has no state of its own, and the record's level can be older than the block's."""
    key = block["key"]
    return needs_look(key, {**records.get(key, {}), "level": block["level"]})


def _place(block: Mapping[str, Any]) -> Tuple[int, int]:
    key = block["key"]
    urgent = 2 if not block["look"] else 0 if block["level"] == "bad" else 1
    return urgent, ORDER.index(key) if key in ORDER else len(ORDER)


def _heard(record: Mapping[str, Any]) -> bool:
    return (number(record.get("heard_s"), 0.0) or 0.0) > 0


def _without(records: Mapping[str, dict]) -> bool:
    """Did the board listen, but without the addition? One that is only switched off, or that
    came during the scan, is another thing, and the features say so themselves."""
    proof, guard = records.get("proof", {}), records.get("guard", {})
    if proof.get("addition") is True or guard.get("mode") == "full":
        return False
    return any(_heard(r) and str(r.get("why") or "").startswith(NEEDS) for r in (proof, guard))


def _channel(records: Mapping[str, dict]) -> Optional[int]:
    """The one channel on which the board listened, when all who say one agree."""
    said = {c for k in ("proof", "jam", "guard")
            if bands.band(c := records.get(k, {}).get("channel")) == "2.4"}
    return said.pop() if len(said) == 1 and any(
        _heard(records.get(k, {})) for k in ("proof", "guard")) else None


def _far_channel(records: Mapping[str, dict]) -> Optional[int]:
    """The one channel on which the stick for 5 GHz listened, when all who say one agree."""
    said = {c for r in records.values() if isinstance(far := r.get("far"), dict)
            and bands.band(c := far.get("channel")) == "5"}
    return said.pop() if len(said) == 1 else None


def _told_elsewhere(block: Mapping[str, Any], records: Mapping[str, dict], have: Set[str],
                    channel: Optional[int]) -> Set[str]:
    """The labels of those facts of this block that another place of the section keeps."""
    key, facts, lead = block["key"], dict(block["facts"]), block["lead"]
    out: Set[str] = set()
    if key == "proof" and "ears" in have and _heard(records.get("proof", {})) \
            and _board_listened(records.get("ears", {})):
        out.add("Listened")                    # the table of the ears has it
    if key == "jam" and channel:
        out.add("Channel")
    if key == "guard":
        net = str(records.get("guard", {}).get("net") or "")
        if channel and not net:                # with the name of the Wi-Fi it says more
            out.add("Channel")
        if "listened to your Wi-Fi for" in lead:
            out.add("Listened")
        if facts.get("Attacks") == "none proven" and "no attack was proven" in lead.lower():
            out.add("Attacks")
        if facts.get("Attacks") == "not judged" and _without(records):
            out.add("Attacks")
        if "rollcall" in have and number(records.get("rollcall", {}).get("heard")) is not None:
            out.add("Devices heard now")       # a second count of the same, minutes later
    if key == "reach" and "guard" in have \
            and facts.get("Network") == records.get("guard", {}).get("net"):
        out.add("Network")
    return out


def _board_listened(ears: Mapping[str, Any]) -> bool:
    rows = ears.get("ears")
    return any(isinstance(e, dict) and e.get("key") == "board"
               and number(e.get("seconds")) is not None
               for e in (rows if isinstance(rows, list) else ()))


def _said(key: str, name: str) -> tuple:
    """What a feature notes in every report, whatever the scan found: ``LIMITS`` in its file,
    and ``COMMON``, which the sentences on top say for all."""
    try:
        return tuple(getattr(importlib.import_module(f"reporting.radio.{key}"), name, ()))
    except Exception:  # noqa: BLE001 - a file that cannot be loaded has shown so already
        return ()
