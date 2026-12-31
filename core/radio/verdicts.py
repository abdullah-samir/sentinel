# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the feature "Wi-Fi alarms" has found out, for those outside of it: a scan that wants to
know who sent the disconnect messages of its time, and a page that lists raw alarms of the board.

The judge of the frames (``core/deauth.py``) and the tags of findings say "forged", people read
"attack". Only this file translates one into the other.

Nothing here raises. Without an engine, or with one of an older version that does not know the
question, the answer is an empty :class:`Window` that says why.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Sequence, Tuple

from core import bands, deauth
from core.radio import client, protocol
from core.radio.files import number
from core.radio.known import Home

OWN, ATTACK, UNCLEAR = "own", "attack", "unclear"
_FROM_FRAMES = {deauth.OWN: OWN, deauth.FORGED: ATTACK}
_TO_FRAMES = {said: frames for frames, said in _FROM_FRAMES.items()}

ROWS_MAX, CASES_MAX = 32, 20
_TIMEOUT = 4.0                             # seconds a scan waits for the engine
DISCONNECT = ("deauth_flood_src", "deauth_flood_aggregate")       # kinds of alarms of the board
_LEVELS = ("good", "note", "warn", "bad")


def of_frames(verdict: Any) -> str:
    """What the judge of the frames said, in the words for people."""
    return _FROM_FRAMES.get(verdict, UNCLEAR) if isinstance(verdict, str) else UNCLEAR


def tag(verdict: str) -> str:
    """The tag of a finding, by which the correlation rules know what the frames showed."""
    return f"deauth:{_TO_FRAMES.get(verdict, deauth.UNCLEAR)}"


# --------------------------------------------------------------------------- #
# for a scan
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Said:
    """What the board's frames showed about one own access point in the time of a scan."""
    source: str                            # its address, "" for alarms that name nobody
    alarms: int = 0
    checks: int = 0                        # how often kept frames were judged
    stretches: int = 0                     # ten-minute stretches with alarms ...
    covered: int = 0                       # ... and those of them in which it proved harmless
    first: float = 0.0                     # epoch of the first alarm
    last: float = 0.0
    verdict: str = UNCLEAR                 # own | attack | unclear
    words: str = ""                        # what did not fit, for the middle of a sentence
    band: str = "2.4"                      # "5": the stick for 5 GHz heard it, not the board


@dataclass(frozen=True)
class Window:
    """All of it. ``why`` says why there is nothing, "" when the engine has answered."""
    rows: Tuple[Said, ...] = ()
    cases: Tuple[dict, ...] = ()           # as the screens show them, the worst first
    others: Mapping[str, int] = field(default_factory=dict)      # alarms of "devices", "networks"
    since: float = 0.0                     # epoch from which on it listened
    heard_s: float = 0.0
    addition: bool = False                 # the board keeps frames, so alarms can be judged
    why: str = ""
    far: Optional[dict] = None             # the stick for 5 GHz, None without one: {"heard_s",
    #                                        "channel", "learning", "alone": there is no board}

    def row(self, source: str) -> Optional[Said]:
        return next((r for r in self.rows if r.source == source), None)

    def attack(self, kind: str, source: str) -> Optional[dict]:
        """The case of this kind that is an attack in the name of this address."""
        return next((c for c in self.cases if c["kind"] == kind and c["verdict"] == ATTACK
                     and c["source"] == source and source), None)


def during(config, since: float, until: float, by: str = "") -> Window:
    """What was found out between these two moments (epoch seconds)."""
    answer = client.ask(config, "proof", "during", {"since": since, "until": until}, by=by,
                        timeout=_TIMEOUT)
    if not answer.ok:
        return Window(why=answer.words or "The radio features gave no answer.")
    data = answer.data
    others = data.get("others") if isinstance(data.get("others"), dict) else {}
    return Window(tuple(r for r in map(_row, _list(data.get("rows"))[:ROWS_MAX]) if r),
                  tuple(cases(data.get("cases"))),
                  {k: _whole(others.get(k)) for k in ("devices", "networks")},
                  max(since, _time(data.get("since"))), _time(data.get("heard_s")),
                  data.get("addition") is True, far=far(data.get("far")))


def far(value: Any) -> Optional[dict]:
    """What an answer or a record says of the stick for 5 GHz, None when it says nothing."""
    if not isinstance(value, dict):
        return None
    channel = value.get("channel")
    return {"heard_s": _time(value.get("heard_s")), "channel": channel if bands.valid(channel)
            else None, "learning": value.get("learning") is True,
            "alone": value.get("alone") is True}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _whole(value: Any) -> int:
    return protocol.whole(value) or 0


def _time(value: Any) -> float:
    return max(0.0, number(value, 0.0))


def _row(r: Any) -> Optional[Said]:
    if not isinstance(r, dict):
        return None
    source, verdict = protocol.address(r.get("source")), r.get("verdict")
    if r.get("source") and not source:
        return None
    checks, stretches = _whole(r.get("checks")), _whole(r.get("stretches"))
    # Nothing is cleared without a look at the frames.
    known = verdict if verdict == ATTACK or verdict == OWN and checks else UNCLEAR
    return Said(source, _whole(r.get("alarms")), checks, stretches,
                min(stretches, _whole(r.get("covered"))), _time(r.get("first")),
                _time(r.get("last")), known, protocol.text(r.get("words"), 300),
                "5" if r.get("band") == "5" else "2.4")


def cases(value: Any) -> List[dict]:
    """The cases of a view, an answer or a record, without those that are not as they should
    be. Each has at least the fields that are read here and in the report."""
    return [c for c in map(_case, _list(value)[:CASES_MAX]) if c]


def _case(c: Any) -> Optional[dict]:
    if not isinstance(c, dict) or not all(isinstance(c.get(k), str) for k in (
            "kind", "verdict", "title", "words")):
        return None
    signs = [{**s, "short": protocol.text(s.get("short"), 60),
              "long": protocol.text(s.get("long"), 200)}
             for s in _list(c.get("signs"))[:8] if isinstance(s, dict)]
    network = [f[1] for f in _list(c.get("facts")) if isinstance(f, (list, tuple))
               and len(f) == 2 and f[0] == "Network"]
    return {**c, "source": protocol.address(c.get("source")), "signs": signs,
            "title": protocol.text(c["title"], 60), "words": protocol.text(c["words"], 300),
            "name": protocol.text(c.get("name") or "".join(map(str, network))),
            "level": c.get("level") if c.get("level") in _LEVELS else "note",
            "first": _time(c.get("first")), "last": _time(c.get("last")),
            "count": _whole(c.get("count"))}


def attacked(run: Any, record: Any) -> bool:
    """Does this scan report an attack on the own Wi-Fi? Then no sentence may ask whether there
    was one, however badly the box heard. ``record``: that of this feature."""
    found = run.get("findings") if isinstance(run, dict) else None
    return any(c["kind"] == "disconnect" and c["verdict"] == ATTACK
               for c in cases(record.get("cases") if isinstance(record, dict) else None)) or any(
        isinstance(f, dict) and f.get("severity") in ("high", "critical")
        and "deauth:forged" in _list(f.get("tags")) for f in _list(found))


def leading(found: Sequence[dict], rows: Sequence[Mapping[str, Any]]) -> Optional[dict]:
    """The case of a scan to tell of first: an attack, a second access point, the own one gone,
    another one that needs a look; a harmless one only when there is nothing to say about the
    alarms in the name of the own access points (``rows``). None: there is no such case."""
    ranked = [(c["kind"] != "disconnect" or c["verdict"] != ATTACK, c["level"] != "bad",
               c["kind"] != "second", c["kind"] != "gone", i)
              for i, c in enumerate(found) if c["level"] in ("bad", "warn")
              or c["kind"] == "gone"]
    return found[min(ranked)[-1]] if ranked else found[0] if found and not rows else None


def sent_by(rows: Sequence[Mapping[str, Any]]) -> str:
    """Who sent the disconnect messages of a scan, all in all: "own" when it is proven for
    every alarm's source; "partly" when only a part of the scan was checked; "attack";
    "probably" when they only carry own addresses; "nobody" when no alarm names one; "" when there
    was none."""
    verdicts = {r["verdict"] for r in rows}
    if not rows:
        return ""
    if ATTACK in verdicts:
        return ATTACK
    if verdicts == {OWN}:                  # Kismet records a part of a scan, never all of it
        return "partly" if any(r.get("by") == "Kismet" or (r.get("covered") or 0)
                               < (r.get("stretches") or 0) for r in rows) else OWN
    return "probably" if any(r["source"] for r in rows) else "nobody"


# --------------------------------------------------------------------------- #
# for a list of raw alarms
# --------------------------------------------------------------------------- #
def of(view: Any, frame: Any, home: Optional[Home] = None) -> Tuple[str, str]:
    """What to write behind a raw ``detection`` line of the board: ``(words, level)``, level as
    in every view. ``view`` is what the feature shows now, ``home`` the own network
    (``engine.home``); without ``home`` only the access points that the view names are known.
    ``("", "")``: nothing can be said, the line stands as it did without this feature."""
    if not isinstance(view, dict) or not isinstance(view.get("incidents"), list) \
            or not isinstance(frame, dict):
        return "", ""
    kind, mac = frame.get("type"), protocol.address(frame.get("mac"))
    router = _case(view.get("router"))
    ours = bool(mac) and (home.is_own(mac) if home else bool(router) and router["source"] == mac)
    now = [c for c in cases(view["incidents"]) if c.get("on") is True and c.get("band") != "5"]
    if kind == "evil_twin":
        second = [c for c in now if c["kind"] == "second"]
        if any(c["verdict"] == ATTACK and c["source"] == mac for c in second):
            return "attack, see Radio", "bad"
        # One of the own name is about the unknown access point, whichever address it names.
        yours = ours or home is not None and protocol.text(frame.get("ssid")) in home.names
        about = next((c for c in second if yours or c["source"] == mac), None)
        if about:
            return "unknown, uses your name", about["level"]
        if ours:
            return "your router, normal", "none"
        return ("not your network", "none") if home and not yours else ("", "")
    if kind not in DISCONNECT:
        return "", ""
    if any(c["kind"] == "disconnect" and c["verdict"] == ATTACK and mac in ("", c["source"])
           for c in now):
        return "attack, see Radio", "bad"
    if not mac:
        return "names nobody", "none"
    if ours:
        proven = router is not None and router["verdict"] == OWN
        return f"your router, {'normal' if proven else 'not proven'}", "none"
    # It may be a neighbour's access point or a device of ours that left.
    return ("not your router", "none") if home else ("", "")
