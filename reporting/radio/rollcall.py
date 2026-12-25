# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The roll call in a report: who answered the scan, and who was only heard on the Wi-Fi.

The step ``blue.roll_call`` writes its record before the follow-up checks have run. A device that
gave no answer by then may be a host of the scan with open ports by now. So the record is held
against the final hosts first: no device stands under "did not answer" here and with its ports a
page further on. The words are those of the panel and the page (``core/radio/rollcall_words.py``).
"""
from __future__ import annotations

from typing import Any, Dict, List

from core.radio import rollcall_words as words
from core.radio.rollcall_run import RECON, Lists, read_run
from core.radio.words import signal_word

NAMED = 10                                 # names behind one sentence
COLUMNS = ("Device", "Last address", "What it did", "Signal")
_BY = {"board": ", by the big antenna", "adapter": ", by the USB adapter",
       "both": ", by the big antenna and the USB adapter"}


def view(data: dict, run: dict, extra: dict) -> dict:
    facts = words.facts_in(data)
    if facts is None:
        return {"lead": _nothing(data, run), "level": "none"}
    lists = read_run(run)
    facts = _by_now(facts, lists)
    unknown = facts["unknown"]
    # The radio guard reports them: then the record holds their number and no list.
    guarded = unknown["n"] > 0 and not unknown["list"] and not facts["apart"]
    said = words.finish(facts, 0.0, source="scan", guarded=guarded)
    return {"lead": _lead(facts), "level": said["level"], "facts": _facts(facts),
            "columns": COLUMNS, "rows": _rows(facts, lists, run, extra),
            "notes": _notes(said["notes"], facts, extra)}


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _nothing(data: dict, run: dict) -> str:
    """Why there was nothing to compare."""
    if data.get("state") != "ok":
        return "It is not known which Wi-Fi is yours, so there is nothing to compare."
    if not _dict(data.get("listened")).get("by"):
        return ("Not a single Wi-Fi device was heard" if read_run(run).ears.keys() - {"board"}
                else "Nothing listened to your Wi-Fi") \
            + " in this scan, so there is nothing to compare."
    steps = _dict(run.get("stats")).get("steps")
    looked = any(_dict(s).get("module") == RECON for s in steps or ())
    heard = data.get("heard")
    return ("This scan listened, but its search for devices did not come to an end"
            if looked else "This scan listened, but asked nobody") \
        + ", so there is nothing to compare." \
        + (f" {_devices(heard)} heard on your Wi-Fi." if isinstance(heard, int) else "")


def _devices(n: int) -> str:
    return "1 device was" if n == 1 else f"{n or 'No'} devices were"


def _by_now(facts: Dict[str, Any], lists: Lists) -> Dict[str, Any]:
    """The same facts, with those who have answered since the record was written."""
    there = {h.mac: h.ip for h in lists.hosts if h.mac and h.answered}
    came = [r for r in facts["missing"] if r["mac"] in there]
    met = [r for r in facts["unknown"]["list"] if r["mac"] in there]
    if not came and not met:
        return facts
    unknown, asked, n = facts["unknown"], facts["asked"], len(came) + len(met)
    back = [*asked["back"], *(
        {"mac": r["mac"], "key": r.get("key") or r["mac"].lower(),
         "name": r.get("name") or there[r["mac"]], "ip": there[r["mac"]]}
        for r in (*came, *met))]
    return {**facts, "answered": facts["answered"] + n, "both": facts["both"] + n,
            "overheard": facts["overheard"] - sum(r["guess"] == "overheard" for r in came),
            "missing": [r for r in facts["missing"] if r not in came],
            "missing_n": facts["missing_n"] - len(came),
            "unknown": {**unknown, "n": unknown["n"] - len(met),
                        "list": [r for r in unknown["list"] if r not in met]},
            "asked": {**asked, "n": max(asked["n"], len(back)), "back": back}}


# --------------------------------------------------------------------------- #
# the pieces of the block
# --------------------------------------------------------------------------- #
def _lead(v: Dict[str, Any]) -> str:
    heard, both, unknown = v["heard"], v["both"], v["unknown"]
    silent = v["missing_n"] + unknown["n"]
    if not heard:
        long = words.heard_for(v["listened"])
        return "No device was heard on your Wi-Fi" + (
            f" in {long} of listening" if v["listened"]["seconds"] > 0 else "") \
            + ", so there is nothing to compare."
    if v["apart"]:
        return f"{_devices(heard)} heard on your Wi-Fi, but " \
               f"{f'only {both}' if both else 'none'} answered. {words.APART}"
    if silent:
        them = "it" if silent == 1 else "them"
        out = f"{_devices(silent)} heard on your Wi-Fi, but did not answer this scan."
        # The scan did try the ports of one whose calls it had overheard.
        if not any(r["guess"] == "overheard" for r in v["missing"]):
            out += f" Nothing on {them} was checked."
        if unknown["list"]:
            n = unknown["n"]
            out += " " + (words.unknown_why(n, unknown["proven"]) if n == silent else
                          f"{n} of them {'was' if n == 1 else 'were'} never found by any scan"
                          + (f": if {'it is' if n == 1 else 'they are'} not yours, change the "
                             "Wi-Fi password." if unknown["proven"] else "."))
        return out
    if both < heard:
        return f"{both} of the {heard} devices that were heard on your Wi-Fi answered this " \
               "scan. What is known about the others stands below."
    all_ = "The one device" if heard == 1 else f"{'Both' if heard == 2 else f'All {heard}'} devices"
    return f"{all_} that {'was' if heard == 1 else 'were'} heard on your Wi-Fi answered this scan."


def _facts(v: Dict[str, Any]) -> List[tuple]:
    asked, by = v["asked"], v["listened"]["by"]
    long = words.heard_for(v["listened"])
    if v["listened"]["seconds"] > 0:
        long += " on your channel"
    return [("Answered", v["answered"]), ("Heard on Wi-Fi", v["heard"]), ("Both", v["both"]),
            ("Listened", long + _BY.get(by, "")),
            ("Asked again", f"{asked['n']} device{'s' if asked['n'] > 1 else ''}, "
                            f"{len(asked['back']) or 'none'} answered" if asked["n"] else "")]


def _rows(v: Dict[str, Any], lists: Lists, run: dict, extra: dict) -> List[tuple]:
    """First those without an answer, the unknown ones on top, then those that came back."""
    names, cards = _dict(extra.get("names")), {
        _dict(h).get("target"): _dict(h) for h in extra.get("hosts") or ()}
    unknown, signal = v["unknown"], {s.mac: signal_word(s.rssi) for s in lists.heard}
    out = [(f"Unknown device {r['mac']}" + (f" ({r['maker']})" if r["maker"] else ""), "",
            words.unknown_why(1, unknown["proven"]), r["signal"]) for r in unknown["list"]]
    out += [(names.get(r["key"]) or r["name"], r["ip"], r["why"], r["signal"])
            for r in v["missing"]]
    for r in v["asked"]["back"]:
        out.append((names.get(r["key"]) or r["name"], r["ip"],
                    f"It answered when asked again. {_ports(cards.get(r['ip'], {}), run)}",
                    signal.get(r["mac"], "")))
    return out


def _ports(card: dict, run: dict) -> str:
    """Has the follow-up scan got to this host? By the report's own rule."""
    if _dict(card.get("assessed")).get("status") in ("scanned", "partial"):
        return "Its ports were checked."
    depth = _dict(_dict(run.get("stats")).get("enrichment")).get("profile")
    return "Its ports were not checked" + (" at this depth." if depth == "quick" else ".")


def _notes(notes: List[str], v: Dict[str, Any], extra: dict) -> List[str]:
    out, given = list(notes), _dict(extra.get("names"))
    names = [given.get(r["key"]) or r["name"] for r in v["names"]["unheard"][:NAMED]]
    if names and v["unheard"]:
        more = v["unheard"] - len(names)
        out.insert(1, f"Not heard: {', '.join(names)}" + (f" and {more} more." if more > 0
                                                          else "."))
    hidden = 0 if v["apart"] else v["missing_n"] - len(v["missing"])
    if hidden > 0:
        out.insert(0, f"{hidden} more without an answer are not listed.")
    hidden = v["unknown"]["n"] - len(v["unknown"]["list"]) if v["unknown"]["list"] else 0
    if hidden > 0:
        out.insert(0, f"{hidden} more unknown device{'s are' if hidden > 1 else ' is'} not listed.")
    return out
