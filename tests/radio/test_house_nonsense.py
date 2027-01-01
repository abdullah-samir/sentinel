# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every order of the movement radar with arguments that make no sense, in a home in which there is something to lose.
Nothing fails inside; an order that was refused has written nothing and changed nothing; and whatever was done is still
there after a start. And a request that is as long as one may be, through the dashboard."""
import json
import logging
import random
import re

import pytest

from core.radio import files
from core.radio.parts import Answer
from tests.radio.house_fields import ORDERS, faults, rules
from tests.radio.simhouse import House
from tests.radio.simstands import quick

OTHERS = ("anew", "bands", "device", "ears_forget", "ears_place", "ears_write", "heading", "inside", "past", "put", "record_flush",
          "record_keep", "record_name", "record_save", "round", "round_stop", "simple", "teach", "teach_forget", "teach_stop",
          "test", "test_forget", "test_stop", "watch", "no_such_order", "", "__init__", "view")
NAMES = sorted({a.rstrip("?") for o in ORDERS.values() for a in o.takes.split()} | {
    "ago", "deg", "ear", "events", "from", "hand", "letter", "of", "next", "on", "only", "rings", "steps", "to", "what", "x", "y"})


class Trouble(logging.Handler):
    """What went wrong inside, as far as somebody has written it into the log."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.said = []

    def emit(self, record):
        if record.exc_info or record.levelno >= logging.ERROR:
            self.said.append(record.getMessage())


@pytest.fixture(scope="module")
def house(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        quick(patch)
        h = House(tmp_path_factory.mktemp("home"))
        h.makes("Kitchen", "Lab", "Hall", "Attic").puts("box", "Hall")
        for n, room in enumerate(("Kitchen", "Lab", "Hall", "Attic")):
            h.puts(n, room)
        h.draws({"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3], "Attic": ["f1", 7, 5, 4, 3]},
                {0: ["Kitchen", .1, .2], "box": ["Hall", .5, .5]})
        h.calls(0, "Kettle").switches(True).walks().learns().watches("Kitchen")
        yield h
        h.lab.engine.close()


def card(h: House) -> dict:
    """Every file that lasts, by what would be another one if somebody had written it."""
    folder = files.folder(h.lab.config).parent
    return {str(p.relative_to(folder)): files.stamp(p) for p in folder.rglob("*") if p.is_file() and "live" not in p.parts}


def odd_things(h: House) -> list:
    """What a page would never send, and among it what it might: the real names of the real things."""
    ids, keys = list(h.mind.flat.rooms), [*(h.key(n) for n in range(4)), "router", "box"]
    return [None, True, False, 0, -1, 7, 1e308, float("nan"), float("inf"), 10 ** 30, "", " ", "x" * 9000, "\x00", "<b>", "../../etc",
            "r000000", "h000000", "w000000", "a1", "f1", [], [None], [[]], {}, {"a": {"b": []}}, ["r000000"] * 300, {"d1": None},
            {"d1": ["r000000", 2, "x"]}, {"box": 7}, [["f1", "x"]] * 9, {k: ["f1", 1, 2, 3, 4] for k in ids}, ids, *ids, *keys, keys,
            "on", "drop", "later", "24 GHz", "Kitchen", "On a shelf", "مطبخ"]


@pytest.mark.parametrize("on", [True, False], ids=["the radar is on", "the radar is off"])
def test_nonsense_does_nothing_and_says_so(house, on):
    h, lot, log, tried, done = house, random.Random(11 + on), Trouble(), 0, 0
    if on is not (h.part.run is not None):
        h.switches(on)
    odd = odd_things(h)
    logging.getLogger("sentinel").addHandler(log)
    try:
        for verb in (*ORDERS, *OTHERS):
            takes = [a.rstrip("?") for a in ORDERS[verb].takes.split()] if verb in ORDERS else None
            was, good = h.says(), 0
            for _ in range(14):
                args = {k: lot.choice(odd) for k in takes or lot.sample(NAMES, 3) if lot.random() < .9}
                if lot.random() < .3:
                    args[lot.choice(NAMES)] = lot.choice(odd)
                before = card(h)
                said = h.ask(verb, **args)
                assert isinstance(said, Answer) and log.said == [], (verb, args)
                assert said.ok or said.words.strip() or said.data, f"{verb}: a button that does nothing and says nothing"
                assert said.ok or card(h) == before, f"{verb} {args}: refused, and written all the same"
                json.dumps(said.data, allow_nan=False)
                tried, good = tried + 1, good + said.ok
            if h.part.walk.walking:
                h.does("walk_stop")
            if not good:
                assert {k: v for k, v in h.says().items() if v != was[k]} == {}, verb
            done += good
            h.run(1).until(lambda: not h.view["rooms"]["busy"], 20)    # another room for the box: its walk is made anew
        assert tried > 800 and done > 40
        h.run(3).until(lambda: not h.view["rooms"]["busy"])
        for _ in range(2):
            view, plan = json.loads(json.dumps(h.view)), json.loads(json.dumps(h.ask("plan").data))
            assert faults(view) + rules(view, plan) == [] and log.said == []
            now = h.says()
            h.restart().until(lambda: not h.view["rooms"]["busy"])
            assert {k: (now[k], v) for k, v in h.says().items() if v != now[k]} == {}, "it is there after a start, as it was"
    finally:
        logging.getLogger("sentinel").removeHandler(log)


# --------------------------------------------------------------------------- through the dashboard
@pytest.fixture
def web(house, tmp_path):
    """The real dashboard with this home behind it: who asks, asks the real radar."""
    from fastapi.testclient import TestClient

    from core.config import Config
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig

    class Engine:
        def __getattr__(self, name):
            return getattr(house.lab.engine, name)

        def ask(self, key, verb, args=None, by="", timeout=8.0):
            return house.lab.ask(key, verb, **(args or {}))
    config = Config(root=tmp_path)
    app = create_app(config, DashConfig(user="admin", password_hash=hash_password("pw"), secret="s", readonly=False,
                                        path=tmp_path / "data" / "dashboard.json"))
    app.state.radio = Engine()
    client = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', client.get("/login").text).group(1)
    client.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
    return lambda verb, args: client.post(f"/api/radio/motion/{verb}", data={
        "csrf": token, "args": args if isinstance(args, str) else json.dumps(args, separators=(",", ":"))})


def test_the_longest_request_of_the_page_is_taken_and_a_longer_one_changes_nothing(house, web):
    """48 rooms on six floors, and sixty devices at once, with what stood there before: nothing that the page can send is longer
    (``PART`` in house-edit.js)."""
    h = house
    while len(h.view["rooms"]["list"]) < 48:
        assert h.ask("room_add", name=f"Room {len(h.view['rooms']['list'])} " + "W" * 30).ok
    ids = [r["id"] for r in h.view["rooms"]["list"]]
    floors = [[f"f{n}", "W" * 24] for n in range(1, 7)]
    rooms = {r: [f"f{n % 6 + 1}", -200 + n, -200 + n, 40, 40] for n, r in enumerate(ids)}
    rev = h.ask("plan").data["rev"]
    assert web("plan_put", {"rev": rev, "floors": floors, "rooms": rooms}).json()["ok"] is True
    things = {"box": [h.view["rooms"]["box_id"] or ids[0], .123, .456]}        # the nonsense of before may have taken its room
    args = {"rev": rev + 1, "floors": floors, "rooms": {r: [f, x + 1, y, w, d] for r, (f, x, y, w, d) in rooms.items()}, "things": things,
            "was": {"floors": floors, "rooms": rooms}}
    spare = 60 * 2 * len('"d1234":["r000000",0.123,0.456],')
    assert 3000 < len(json.dumps(args, separators=(",", ":"))) + spare < 8000
    said = web("plan_put", args)
    assert said.status_code == 200 and said.json()["ok"] is True and h.ask("plan").data["rooms"][ids[0]] == ["f1", -199, -200, 40, 40]
    was, now = card(h), h.says()
    for odd in ({"rev": rev + 2, "rooms": rooms, "more": "x" * 8000}, "{" * 7000, "[" * 7999, '{"rev":', "null", "[]", "7", '"x"'):
        said = web("plan_put", odd)
        assert said.status_code in (200, 400) and (said.json()["ok"] is False and said.json()["words"]), odd if len(odd) < 99 else odd[:60]
        assert card(h) == was
    assert h.says() == now
    for verb in ("plan_put", "room_name", "name", "room_add", "answer", "walk"):
        said = web(verb, {"id": "x" * 3800, "name": "y" * 3800}).json()
        assert said["ok"] in (True, False) and len(json.dumps(said)) < 200_000
    json.loads(json.dumps(h.view, allow_nan=False))
