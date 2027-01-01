# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every field that the radar with rooms gives its page and that the one before did not have, one
line for each: where it stands, what kind of thing it is, which part of the program makes it::

    faults(view)                           # [] or what does not fit, in words
    faults(answer.data, PLAN)              # the same for the answer of the order `plan`
    rules(view, pulse=pulse)               # what must agree between the fields

The stand-in (``house_stand_in.py``) is made after this table and is held against it by a test, and so is
the real program when its parts are put together. So the page, which was built on the stand-in, fits it.

A path: ``a.b`` a field of a field, ``a[]`` each entry of a list, ``a{}`` each value of a table (its keys
are then of the kind after ``by``), ``a?`` a field that may be missing. A kind: names from ``KINDS`` and
words in quotes, ``|`` between them. Every other field is ALWAYS there, also while the radar is off or has
nothing to say: "" for a word or an id, null for a thing with fields, [] and {}. What the table does not
name must not stand inside something new: a wrong name would only leave something dark on the page."""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple


# --- kinds ------------------------------------------------------------------------------------------
def _number(x: Any, low: float = 0, high: float = 4e9) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and low <= x <= high


def _count(x: Any) -> bool:
    return type(x) is int and 0 <= x < 100_000


def _like(pattern: str) -> Callable[[Any], bool]:
    fits = re.compile(pattern)
    return lambda x: isinstance(x, str) and fits.fullmatch(x) is not None


def _row(*kinds: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda x: isinstance(x, (list, tuple)) and len(x) == len(kinds) and all(k(v) for k, v in zip(kinds, x))


def _step(x: Any) -> bool:
    return type(x) is int and -200 <= x <= 200


def _side(x: Any) -> bool:
    return type(x) is int and 2 <= x <= 40


def _share(x: Any) -> bool:
    return _number(x, 0, 1)


_room, _floor = _like(r"r[0-9a-f]{6}"), _like(r"f[1-9][0-9]?")
KINDS: Dict[str, Callable[[Any], bool]] = {
    "null": lambda x: x is None,
    "object": lambda x: isinstance(x, dict),
    "list": lambda x: isinstance(x, (list, tuple)),
    "yes": lambda x: isinstance(x, bool),
    "text": lambda x: isinstance(x, str),                              # also ""
    "words": lambda x: isinstance(x, str) and bool(x.strip()),         # never ""
    "count": _count,
    "number": lambda x: _number(x, -1e6, 1e6),
    "share": _share,                                                   # 0 to 1
    "time": lambda x: _number(x, 1e9),                                 # seconds since 1970
    "room": _room,                                                     # r0c4d1e
    "home": _like(r"h[0-9a-f]{6}"),
    "key": _like(r"router|[dpne][0-9]{1,4}"),                          # of a device, as today
    "letter": _like(r"[b-i]"),                                         # of an extra ear
    "ring": lambda x: x in (1, 2, 3) and type(x) is int,
    "asks": _like(r"unsaved|home|moved|same|draft|box-room|faces|walk|plan|look|(one|two):a[0-9]+"),
    "of": lambda x: _row(_count, _count)(x) and x[0] <= x[1],          # [38, 45]
    "apart": lambda x: _row(_count, _count, lambda w: w in ("well", "weakly", "not"))(x) and x[0] <= x[1],
    "floor": _row(_floor, lambda x: isinstance(x, str) and 0 < len(x) <= 24),
    "rect": _row(_floor, _step, _step, _side, _side),                  # floor, x, y, width, height
    "spot": _row(_room, _share, _share),                               # room, along its width, down its height
    "pair": lambda x: isinstance(x, (list, tuple)) and len(x) == 2 and all(v is None or _number(v, -200, 200) for v in x),
}


class F(NamedTuple):
    path: str
    kind: str
    part: str                              # who makes it: base, R, S, W, O, L
    by: str = ""                           # the kind of the keys of a table


# --- the view, once a second (SPEC 4.2) ------------------------------------------------------------------
FIELDS: Tuple[F, ...] = (
    F("question", "null | object", "base"),
    F("question.id", "asks", "base"),
    F("question.say", "words", "base"),                                # the first sentence is the headline
    F("question.yes", "text", "base"),                                 # the first button, "" for none
    F("question.no", "text", "base"),
    F("question.opens", "'' | 'walk' | 'plan' | 'box-room' | 'look'", "base"),
    F("unread", "text", "base"),                                       # a file that could not be read and was kept: the page says it once

    F("rooms", "object", "R"),
    F("rooms.home", "object", "R"),
    F("rooms.home.id", "home | ''", "R"),
    F("rooms.home.new", "yes", "R"),
    F("rooms.list", "list", "R"),                                      # in the owner's order
    F("rooms.list[]", "object", "R"),
    F("rooms.list[].id", "room", "R"),
    F("rooms.list[].name", "words", "R"),
    F("rooms.list[].things", "count", "R"),                            # what stands there, without the box
    F("rooms.list[].lines", "count", "R"),                             # ... and has a line now
    F("rooms.list[].box", "yes", "R"),
    F("rooms.list[].ear", "letter | ''", "R"),
    F("rooms.list[].word", "'here' | 'well' | 'weakly' | 'hardly' | 'unknown' | 'not walked'", "R"),
    F("rooms.list[].say", "text", "R"),
    F("rooms.list[].help", "text", "R"),
    F("rooms.list[].seen", "null | of", "R"),                          # seconds noticed, seconds in it
    F("rooms.list[].apart", "null | apart", "R"),
    F("rooms.list[].near", "null | ring", "R"),                        # of the nearest device in it
    F("rooms.list[].walk", "yes", "R"),                                # was it on the walk that counts?
    F("rooms.gone", "list", "R"),                                      # the newest first
    F("rooms.gone[]", "object", "R"),
    F("rooms.gone[].id", "room", "R"),
    F("rooms.gone[].name", "words", "R"),
    F("rooms.gone[].at", "time", "R"),
    F("rooms.gone[].into", "text", "R"),                               # the word of the room it was joined to
    F("rooms.ready", "list", "R"),
    F("rooms.ready[]", "words", "R"),
    F("rooms.watched", "list", "R"),
    F("rooms.watched[]", "room", "R"),
    F("rooms.likely", "yes", "R"),                                     # the switch "Also when it is only likely"
    F("rooms.tells", "'here' | 'likely' | 'elsewhere' | 'unsure' | 'all' | ''", "R"),
    F("rooms.tells_say", "object", "R"),
    F("rooms.tells_say.word", "text", "R"),                            # "": the words of today count
    F("rooms.tells_say.small", "text", "R"),
    F("rooms.tells_say.note", "text", "R"),
    F("rooms.draft", "null | object", "W"),
    F("rooms.draft.say", "words", "W"),
    F("rooms.draft.on", "yes", "W"),                                   # may it go on?
    F("rooms.draft.rooms", "list", "W"),
    F("rooms.draft.rooms[]", "object", "W"),
    F("rooms.draft.rooms[].id", "room", "W"),
    F("rooms.draft.rooms[].name", "words", "W"),
    F("rooms.draft.rooms[].n", "count", "W"),
    F("rooms.busy", "yes", "W"),                                       # "One moment."
    F("rooms.box", "text", "R"),
    F("rooms.box_id", "room | ''", "R"),
    F("rooms.say", "text", "W"),
    F("rooms.proof", "null | object", "W"),
    F("rooms.proof.ok", "yes", "W"),
    F("rooms.proof.say", "words", "W"),
    F("rooms.proof.then", "text", "W"),
    F("rooms.proof.sure", "text", "W"),
    F("rooms.proof.short", "text", "W"),
    F("rooms.proof.right", "count", "W"),
    F("rooms.proof.of", "count", "W"),
    F("rooms.proof.at", "time", "W"),
    F("rooms.proof.always", "null | object", "W"),                     # always saying this room would be right in ...
    F("rooms.proof.always.id", "room", "W"),
    F("rooms.proof.always.name", "words", "W"),
    F("rooms.proof.always.right", "count", "W"),
    F("rooms.proof.rooms", "list", "W"),
    F("rooms.proof.rooms[]", "object", "W"),
    F("rooms.proof.rooms[].id", "room", "W"),
    F("rooms.proof.rooms[].name", "words", "W"),
    F("rooms.proof.rooms[].right", "count", "W"),
    F("rooms.proof.rooms[].of", "count", "W"),
    F("rooms.now", "null | object", "R"),                              # the room that is named now
    F("rooms.now.room", "words", "R"),
    F("rooms.now.id", "room", "R"),
    F("rooms.now.second", "text", "R"),
    F("rooms.now.keys", "list", "R"),
    F("rooms.now.keys[]", "key", "R"),
    F("rooms.unsure", "yes", "R"),
    F("rooms.gave_up", "yes", "W"),
    F("rooms.given", "count", "R"),
    F("rooms.walk", "null | object", "W"),
    F("rooms.walk.rooms", "list", "W"),
    F("rooms.walk.rooms[]", "object", "W"),
    F("rooms.walk.rooms[].id", "room", "W"),
    F("rooms.walk.rooms[].name", "words", "W"),
    F("rooms.walk.rooms[].n", "count", "W"),
    F("rooms.walk.in", "room | ''", "W"),
    F("rooms.walk.long", "yes", "W"),                                  # half a minute in this room is over
    F("rooms.walk.back", "yes", "W"),
    F("rooms.walk.done", "yes", "W"),
    F("rooms.walk.say", "text", "W"),

    F("plan", "object", "L"),
    F("plan.rev", "count", "L"),
    F("plan.rooms", "count", "L"),                                     # so many lie on it
    F("plan.guess", "yes", "L"),
    F("plan.stamp", "words", "L"),                                     # another one: ask `plan` again
    F("lit", "object", "L"),
    F("lit.named", "room | ''", "L"),
    F("lit.also", "list", "L"),
    F("lit.also[]", "room", "L"),
    F("ago", "object", "L"),                                           # seconds since it was named, in steps of 30, one hour at most
    F("ago{}", "count", "L", "room"),
    F("few", "list", "L"),
    F("few[]", "room", "L"),

    F("alike", "list", "O"),                                           # proposals, the oldest first
    F("alike[]", "object", "O"),
    F("alike[].id", "words", "O"),
    F("alike[].keys", "list", "O"),
    F("alike[].keys[]", "key", "O"),
    F("alike[].why", "words", "O"),
    F("map.points[]", "object", "O"),                                  # one for each device, not for each line
    F("map.points[].in", "null | room | ''", "O"),                     # null exactly where `room` is null
    F("map.points[].ear?", "letter", "O"),
    F("map.points[].one?", "object", "O"),                             # only of a bound one
    F("map.points[].one.by", "'you' | 'box'", "O"),
    F("map.points[].one.lines", "list", "O"),
    F("map.points[].one.lines[]", "object", "O"),
    F("map.points[].one.lines[].key", "key", "O"),
    F("map.points[].one.lines[].band", "'2.4' | '5'", "O"),
    F("map.points[].one.lines[].name", "text", "O"),
    F("map.points[].one.lines[].dbm", "null | number", "O"),
    F("map.points[].one.lines[].rate", "number", "O"),
    F("map.points[].one.lines[].stands", "yes", "O"),                  # it speaks for the device now
    F("map.points[].more", "null | object", "O"),                      # null only for a light
    F("map.points[].more.on", "yes", "O"),
    F("map.points[].more.is", "'off' | 'usual' | 'up' | 'more' | 'fewer' | 'little' | 'bears' | 'rests' | 'held'", "O"),
    F("map.points[].more.why", "text", "O"),
    F("map.points[].more.left", "number", "O"),
    F("map.points[].more.asked", "number", "O"),
    F("map.points[].more.heard", "number", "O"),
    F("map.points[].more.say", "text", "O"),
    F("map.points[].more.warn", "text", "O"),                          # asked before it is switched on
    F("map.points[].more.cannot", "text", "O"),                        # stands in the place of the switch
    F("ears.all[]", "object", "R"),
    F("ears.all[].in", "room | ''", "R"),
)

# --- the pulse, some times a second ----------------------------------------------------------------------
PULSE: Tuple[F, ...] = (
    F("rooms", "object", "L"),
    F("rooms.in", "null | room", "L"),
    F("rooms.lines", "object", "L"),                                   # of LINES, also of those below a row
    F("rooms.lines{}", "pair", "L", "key"),
    F("rooms.chances", "object", "L"),
    F("rooms.chances{}", "share", "L", "room"),
)

# --- the answer of the order `plan`, also of `plan_back`, and of `plan_put` when another page was quicker --------
PLAN: Tuple[F, ...] = (
    F("rev", "count", "L"),
    F("guess", "yes", "L"),
    F("floors", "list", "L"),                                          # the lowest first
    F("floors[]", "floor", "L"),
    F("rooms", "object", "L"),
    F("rooms{}", "rect", "L", "room"),
    F("things", "object", "L"),                                        # only those with a place of their own
    F("things{}", "spot", "L", "thing"),
    F("others", "list", "L"),                                          # what has no line now
    F("others[]", "object", "L"),
    F("others[].key", "key", "L"),
    F("others[].name", "words", "L"),
    F("others[].kind", "'router' | 'fixed' | 'ear'", "L"),
    F("others[].in", "room | ''", "L"),
    F("others[].ear?", "letter", "L"),                                 # with the kind "ear"
    F("more", "count", "L"),                                           # so many were left out
    F("back", "count", "L"),                                           # so many older plans
    F("after", "yes", "L"),                                            # "Take that back" is possible
    F("other?", "yes", "L"),                                           # another page was quicker
)
KINDS["thing"] = lambda x: x == "box" or KINDS["key"](x)

# --- looking back: the order `past`, /api/radar/log, /api/radar/record/<id>, /api/radar/rooms ----------------------
NAMES = (F("names", "object", "L"), F("names{}", "words", "L", "room"))
PAST: Tuple[F, ...] = (*NAMES, F("in", "list", "L"), F("in[]", "room", "L"),
                       F("events", "list", "L"), F("events[]", "object", "L"), F("events[].in", "room | ''", "L"))
LOG: Tuple[F, ...] = (*NAMES, F("events", "list", "L"), F("events[]", "object", "L"), F("events[].in", "room | ''", "L"))
RECORD: Tuple[F, ...] = (*LOG, F("home", "home | ''", "L"), F("parts", "list", "L"), F("parts[]", "object", "L"),
                         F("parts[].home", "home | ''", "L"))
HOUR: Tuple[F, ...] = (*NAMES, F("from", "time", "L"), F("step", "count", "L"), F("n", "count", "L"),
                       F("rooms", "object", "L"), F("rooms{}", "list", "L", "room"), F("rooms{}[]", "null | share", "L"),
                       F("noted", "list", "L"), F("noted[]", "null | share", "L"))

# Where fields of before stand beside the new ones: what the table does not name is no fault there.
OPEN = {"", "map", "map.points[]", "ears", "ears.all[]", "events[]", "parts[]", "past"}


# --- the orders (SPEC 4.1) -----------------------------------------------------------------------------------
class O(NamedTuple):  # noqa: E742
    """``takes``: its arguments, ``?`` for one that may be missing; ``gives``: ``data`` of an answer that is
    ok; ``asks``: ``data`` of one that is not, because the owner has to say more; ``off``: also while the
    radar is off."""
    part: str
    off: bool
    takes: str = ""
    gives: str = ""
    asks: str = ""


ORDERS: Dict[str, O] = {
    "room_add": O("R", True, "name", "id"),
    "room_name": O("R", True, "id name was?", "", "join"),
    "room_gone": O("R", True, "id sure", "", "ask"),
    "room_join": O("R", True, "id into sure", "", "ask"),
    "room_back": O("R", True, "id", "", "join"),
    "room_order": O("R", True, "ids"),
    "home_same": O("R", True, "home?", "home rooms"),
    "home_new": O("R", True),
    "home_gone": O("R", True, "sure home?", "", "ask home"),
    "room": O("R", True, "key id? room? was?"),
    "watch_rooms": O("R", True, "ids likely"),
    "box_room": O("S", True, "id? carried? undo?"),
    "stand": O("S", True, "same? faces?"),
    "walk": O("W", False, "rooms", "", "ask on"),
    "walk_in": O("W", False, "room ago?"),
    "walk_more": O("W", True, "do"),                                   # "on" only while the radar is on
    "walk_back": O("W", False), "walk_pause": O("W", False), "walk_done": O("W", False),
    "walk_stop": O("W", False), "walk_forget": O("W", False),
    "plan": O("L", True, "", "rev guess floors rooms things others more back after"),
    "plan_put": O("L", True, "rev floors? rooms? things? was?", "rev"),
    "plan_lay": O("L", True, "floor all", "rooms"),
    "plan_back": O("L", True, "rev forth?", "rev guess floors rooms things others more back after"),
    "one": O("O", True, "keys room? sure?", "n key", "ask rooms say"),
    "one_yes": O("O", True, "id room? sure?", "n key", "ask rooms say"),
    "one_no": O("O", True, "id", "n"),
    "one_apart": O("O", True, "key line?", "n"),
    "one_undo": O("O", True, "n"),
    "name": O("O", True, "key name was?", "was"),                      # the name that a person had given before, "" for none
    "more": O("O", False, "key on"),
    "answer": O("base", True, "id yes"),
}


# --- checking ---------------------------------------------------------------------------------------------------
class _Node:
    def __init__(self) -> None:
        self.kind, self.by, self.may_miss = "", "", False
        self.below: Dict[str, _Node] = {}


def _tree(table: Sequence[F]) -> _Node:
    root = _Node()
    for f in table:
        node = root
        for piece in re.findall(r"[^.\[\]{}]+|\[\]|\{\}", f.path):
            node = node.below.setdefault(piece.rstrip("?"), _Node())
        node.kind, node.by, node.may_miss = f.kind, f.by, f.path.endswith("?")
    return root


def is_kind(value: Any, kind: str) -> bool:
    """``kind``: as in the table, for example ``room | ''``."""
    for one in (k.strip() for k in kind.split("|")):
        if value == one[1:-1] if one[:1] == "'" else KINDS[one](value):
            return True
    return False


def faults(said: Any, table: Sequence[F] = FIELDS, name: str = "view") -> List[str]:
    """What does not fit the table: a field that is missing, of another kind, or unknown. ``name``: how the
    whole is called in the words."""
    out: List[str] = []

    def look(value: Any, node: _Node, path: str, at: str) -> None:
        if node.kind and not is_kind(value, node.kind):
            out.append(f"{at}: {repr(value)[:60]} is not {node.kind}")
            return
        if isinstance(value, dict):
            each = node.below.get("{}")
            for key, child in (value.items() if each else ()):
                if each.by and not is_kind(key, each.by):
                    out.append(f"{at}: {key[:40]!r} is no {each.by}")
                look(child, each, path + "{}", f"{at}[{key}]")
            for key, child in node.below.items():
                if key in ("{}", "[]"):
                    continue
                if key in value:
                    look(value[key], child, f"{path}.{key}".lstrip("."), f"{at}.{key}")
                elif not child.may_miss and child.kind:
                    out.append(f"{at}.{key} is missing")
                elif child.below and not child.kind:                   # only named on the way: `map`, `ears`
                    look({}, child, f"{path}.{key}".lstrip("."), f"{at}.{key}")
            if node.below and not each and path not in OPEN:
                out.extend(f"{at}.{key} is not in the table" for key in value if key not in node.below)
        elif isinstance(value, (list, tuple)) and "[]" in node.below:
            for i, x in enumerate(value):
                look(x, node.below["[]"], path + "[]", f"{at}[{i}]")
    look(said, _tree(table), "", name)
    return out


ADDRESS = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)


def rules(view: Mapping[str, Any], plan: Optional[Mapping[str, Any]] = None,
          pulse: Optional[Mapping[str, Any]] = None) -> List[str]:
    """What must agree between the fields, whatever they say."""
    out: List[str] = []
    rooms = view["rooms"]
    shown = {r["id"]: r for r in rooms["list"]}

    def there(ids: Sequence[str], where: str) -> None:
        out.extend(f"{where}: {i} is not in rooms.list" for i in ids if i and i not in shown)
    there([rooms["box_id"]], "rooms.box_id")
    there(rooms["watched"], "rooms.watched")
    there([view["lit"]["named"], *view["lit"]["also"]], "lit")
    there(list(view["ago"]), "ago")
    there(view["few"], "few")
    there([p["in"] for p in view["map"]["points"]], "map.points[].in")
    there([e["in"] for e in view["ears"]["all"]], "ears.all[].in")
    for part in ("now", "walk"):
        x = rooms[part] or {}
        there([x.get("id", ""), x.get("in", ""), *(r["id"] for r in x.get("rooms", ()))], f"rooms.{part}")
    if len(set(shown)) != len(rooms["list"]) or len({r["name"].casefold() for r in rooms["list"]}) != len(shown):
        out.append("rooms.list: a room or a name stands there twice")
    if [r["id"] for r in rooms["list"] if r["box"]] != ([rooms["box_id"]] if rooms["box_id"] else []):
        out.append("rooms.list[].box and rooms.box_id say two things")
    if rooms["box"] != (shown[rooms["box_id"]]["name"] if rooms["box_id"] in shown else ""):
        out.append("rooms.box is not the name of rooms.box_id")
    if any((p["in"] is None) != (p["room"] is None) or p["in"] in shown and p["room"] != shown[p["in"]]["name"]
           for p in view["map"]["points"]):
        out.append("map.points[]: room and in say two things")
    if bool(rooms["tells_say"]["word"]) != bool(rooms["watched"]):
        out.append("rooms.tells_say.word: there exactly while a room is watched")
    lit = view["lit"]
    if len(lit["also"]) + bool(lit["named"]) > 3 or lit["named"] in lit["also"]:
        out.append("lit: three rooms at most, each once")
    if lit["named"] and (not rooms["now"] or rooms["now"]["id"] != lit["named"]):
        out.append("lit.named and rooms.now say two things")
    if view.get("now") != "moving" and (lit["named"] or lit["also"]):
        out.append("lit: nothing moves, so no room is lit")
    if rooms["busy"] and (lit["named"] or lit["also"] or rooms["now"]):
        out.append("rooms.busy: until it is ready nothing is named")
    for p in view["map"]["points"]:
        if "one" in p and sum(x["stands"] for x in p["one"]["lines"]) != 1:                      # one line alone: the others are not heard now
            out.append(f"map.points[]: {p['key']} has no line, or not one that stands for it")
    keys = [p["key"] for p in view["map"]["points"]]
    if len(set(keys)) != len(keys):
        out.append("map.points[]: a key stands there twice")
    if plan is not None:
        others = [t["key"] for t in plan["others"]]
        out.extend(f"plan: {k} is a row and stands in others" for k in others if k in keys)
        out.extend(f"plan.things: {k} is nobody" for k in plan["things"] if k not in {*keys, *others, "box"})
        there([*plan["rooms"], *(t["in"] for t in plan["others"])], "plan")
        if plan["rev"] != view["plan"]["rev"] or len(plan["rooms"]) != view["plan"]["rooms"]:
            out.append("plan: rev or the number of rooms is not that of the view")
    if pulse is not None:
        rows = (pulse.get("waves") or {}).get("rows") or []
        if rows and len(rows[0]) != len(keys):
            out.append(f"pulse.waves: {len(rows[0])} columns for {len(keys)} rows")
        lines = {x["key"] for p in view["map"]["points"] for x in p.get("one", {}).get("lines", ())} | set(keys)
        out.extend(f"pulse.rooms.lines: {k} is no line" for k in pulse["rooms"]["lines"] if k not in lines)
        there(list(pulse["rooms"]["chances"]), "pulse.rooms.chances")
    for what, said in (("view", view), ("plan", plan), ("pulse", pulse)):
        found = ADDRESS.search(repr(said)) if said is not None else None
        if found:
            out.append(f"{what}: an address stands in it, {found.group()[:8]}...")
    return out


__all__ = ["ADDRESS", "F", "FIELDS", "HOUR", "KINDS", "LOG", "O", "ORDERS", "PAST", "PLAN", "PULSE", "RECORD",
           "faults", "is_kind", "rules"]
