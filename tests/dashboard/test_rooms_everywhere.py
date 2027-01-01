# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A room has one name, wherever it is shown: on Assets, in the report and its PDF, on the map of the network, in Find it
and at the Tripwire. And a dashboard for reading only says nothing of any of it that it did not say before. The home
and all addresses are invented."""
import json
import re
from types import SimpleNamespace

import pytest

from core import device_names
from core.radio import known as known_, outpost_book, places, room_book
from core.radio.find_list import FindList
from core.radio.known import Device, Known
from core.tripwire.who import who
from dashboard import topology_data
from dashboard.radio import snapshot
from reporting import report_engine
from tests.dashboard.radio_web import LAMP_KEY, lamp, make_web, plain, save_run
from tests.radio import helpers
from tests.radio import simboard as sim
from tests.radio.simear import key_of

RUN, PLUG, EAR = "20261220T100000_quick_recon_aaaaaa", "00:00:5E:00:53:61", "00:00:5E:00:53:71"
ROUTER = {"ip": "192.0.2.1", "mac": sim.ROUTER, "hostname": "gw", "open_ports": []}


@pytest.fixture
def web(tmp_path):
    web = make_web(tmp_path)
    save_run(web.config, RUN, assets=[lamp(), ROUTER, {**lamp(mac=PLUG, ip="192.0.2.31"), "hostname": "plug"},
                                      {**lamp(mac=EAR, ip="192.0.2.32"), "hostname": "esp"}])
    room_book.enter(web.config, sim.ROUTER)
    return web


def write(web, text, key=LAMP_KEY):
    return web.post("/assets/place", data={"csrf": web.token, "key": key, "place": text}, follow_redirects=False)


# --------------------------------------------------------------------------- one name
def test_a_new_name_is_on_every_page(web, monkeypatch):
    made = []
    monkeypatch.setattr(report_engine, "write_pdf", lambda html, path: (made.append(html), path.write_bytes(b"%PDF"), "")[-1])
    assert write(web, "Office, On a shelf").status_code == 303
    room = room_book.load(web.config).named("Office")
    known_.known(web.config)
    pages = {"assets": "/assets", "device": f"/assets/{LAMP_KEY}", "report": f"/run/{RUN}/export/html",
             "text": f"/run/{RUN}/export/md", "pdf": f"/run/{RUN}/export/pdf"}

    def texts():
        out = {k: web.get(v).text for k, v in pages.items()}
        out["pdf"] = made[-1]
        book = known_.known(web.config)
        out["map"] = json.dumps(topology_data.payload(web.config)["hosts"], ensure_ascii=False)
        out["address book"] = book.exact(sim.LAMP).place
        out["tripwire"] = who(web.config, book, "192.0.2.30", sim.LAMP)["about"]
        return out
    assert all("Office, On a shelf" in t for t in texts().values()) and len(made) == 1
    web.get(pages["pdf"])
    assert len(made) == 1                                  # it is still true
    room_book.rename(web.config, room.id, "Study")
    now = texts()
    assert [k for k, t in now.items() if "Study, On a shelf" not in t] == [] and len(made) == 2
    assert [k for k, t in now.items() if "Office, On" in t] == []
    room_book.delete(web.config, room.id)                  # the spot stays, the room is gone
    now = texts()
    assert [k for k, t in now.items() if "Study" in t] == [] and now["address book"] == "On a shelf"
    room_book.back(web.config, room.id)
    assert all("Study, On a shelf" in t for t in texts().values())


def test_the_rooms_of_the_home_are_offered_first_in_the_owners_order(web):
    for name in ("Workshop", "Kitchen", "<Den>", "Attic"):
        room_book.add(web.config, name)
    book = room_book.load(web.config)
    room_book.order(web.config, [book.named(n).id for n in ("Kitchen", "Workshop")])
    page = web.get(f"/assets/{LAMP_KEY}").text
    offered = re.findall(r'<option value="([^"]*)"', re.search(r'<datalist id="rooms">.*?</datalist>', page, re.S).group())
    assert offered[:6] == ["Kitchen", "Workshop", "&lt;Den&gt;", "Attic", "Living room", "Bedroom"]
    assert len(offered) == len({x.casefold() for x in offered}) and "Garage" in offered
    room_book.enter(web.config, "02:00:00:00:99:01")       # in another home they are not known
    assert places.offered(web.config) == list(places.ROOMS)


def test_find_it_shows_the_new_name_too_and_offers_the_rooms_first(web):
    device = Device(LAMP_KEY, sim.LAMP, "192.0.2.30", "lamp", "smart_device", here=True, in_last_run=True)
    book, home = Known((device,), ready=True), helpers.home()
    heard = SimpleNamespace(at=0.0, seen={}, ears={"2.4": SimpleNamespace(at=None), "5": SimpleNamespace(at=None)})
    box = SimpleNamespace(config=web.config, presence=heard, known=lambda: book, home=lambda: home, mono=lambda: 100.0,
                          board=SimpleNamespace(addition=None, channel=6), view_of=lambda key: {},
                          ears=lambda: {"5": SimpleNamespace(on=False, channel=None)})
    write(web, "Office, On a shelf")
    for name in ("Hall", "Attic"):
        room_book.add(web.config, name)
    list_ = FindList(box)
    list_.refresh()
    assert list_.places[0]["place"] == "Office, On a shelf" and list_.used == ["Office", "Hall", "Attic", "Office, On a shelf"]
    room_book.rename(web.config, room_book.load(web.config).named("Office").id, "Study")
    list_.refresh()
    assert list_.places[0]["place"] == list_.rows[0]["place"] == "Study, On a shelf"
    assert list_.used == ["Study", "Hall", "Attic", "Study, On a shelf"]


def test_a_word_for_a_device_at_home_is_a_room_of_the_home_also_when_the_box_is_somewhere_else(web):
    """In the office he writes down where the lamp at home stands. The radar has never heard it, but a scan has met it."""
    save_run(web.config, "20261221T100000_quick_recon_bbbbbb", assets=[lamp(), {**ROUTER, "open_ports": [80]}], stats={
        "status": "complete", "hosts_up": 2, "network": {"gateway": "192.0.2.1"}})
    room_book.add(web.config, "Hall")
    room_book.enter(web.config, "02:00:00:00:99:01")
    assert write(web, "Kitchen, On a shelf").status_code == 303
    book = room_book.load(web.config)
    assert [r.name for r in book.shown()] == [] and [r.name for r in book.shown(book.home_of(sim.ROUTER).id)] == ["Hall", "Kitchen"]
    room_book.enter(web.config, sim.ROUTER)
    assert places.rooms(web.config)[LAMP_KEY] == (room_book.load(web.config).named("Kitchen").id, "Kitchen")


def test_a_word_typed_on_assets_is_a_room_of_the_list(web):
    write(web, "Loft, On a table")
    write(web, "loft", key=PLUG.lower())
    rooms = room_book.load(web.config).shown()
    assert [r.name for r in rooms] == ["Loft"] and {v["room"] for v in places.places(web.config).values()} == {rooms[0].id}
    room_book.delete(web.config, rooms[0].id)
    write(web, "Loft")                                     # who types it again has it back, with the plug in it
    assert [r.id for r in room_book.load(web.config).shown()] == [rooms[0].id]
    assert places.places(web.config)[PLUG.lower()]["place"] == "loft"


def test_the_room_of_an_extra_ear_is_said_in_one_place(web):
    outpost_book.add(web.config, key_of(1), "Hall", mac=EAR, network=sim.ROUTER)
    assert write(web, "Study, On the wall", key=EAR.lower()).status_code == 303
    ear = outpost_book.load(web.config).ear("b")
    assert (ear.room, ear.room_id) == ("Study", room_book.load(web.config).named("Study").id)
    assert device_names.load(web.config)[EAR.lower()] == "Radar ear, Study"
    assert places.places(web.config)[EAR.lower()]["place"] == "Study, On the wall"
    said = write(web, "", key=EAR.lower())
    assert said.status_code == 500 and "An extra ear needs a room. Say where it stands now." in plain(said.text)
    assert places.places(web.config)[EAR.lower()]["place"] == "Study, On the wall"


# --------------------------------------------------------------------------- a dashboard for reading only
SECRET = "Sekret"
EVERY = {                                                  # every field of the view that the rooms have brought (SPEC 4.2)
    "state": "ok", "why": f"{SECRET} why", "headline": f"Movement in {SECRET}", "level": "note", "now": "moving", "at": 1.0,
    "where": f"{SECRET}, likely.", "unread": f"{SECRET} could not be read.",
    "map": {"points": [{"key": "d3", "name": SECRET, "room": SECRET, "in": "r5b2c3d", "ear": "b", "more": {"say": SECRET},
                        "one": {"by": "you", "lines": [{"key": "d3", "band": "2.4", "name": SECRET, "dbm": -54}]}}], "n": 1},
    "alike": [{"id": "a7", "keys": ["router", "d4"], "why": SECRET}],
    "question": {"id": "home", "say": SECRET, "yes": SECRET, "no": SECRET, "opens": ""},
    "rooms": {"home": {"id": "h1a2b3c", "new": False},
              "list": [{"id": "r5b2c3d", "name": SECRET, "say": SECRET, "help": SECRET, "word": "well", "seen": [38, 45]}],
              "gone": [{"id": "r77aa01", "name": SECRET, "at": 1.0, "into": SECRET}], "ready": [SECRET],
              "watched": ["r5b2c3d"], "likely": True, "tells": "here",
              "tells_say": {"word": f"Movement in {SECRET}", "small": SECRET, "note": SECRET},
              "draft": {"say": SECRET, "on": True, "rooms": []}, "busy": True, "box": SECRET, "box_id": "r5b2c3d",
              "say": SECRET, "proof": {"ok": True, "say": SECRET, "rooms": []}, "unsure": False, "gave_up": False, "given": 5,
              "now": {"room": SECRET, "id": "r5b2c3d", "second": SECRET, "keys": ["d3"]},
              "walk": {"rooms": [{"id": "r5b2c3d", "name": SECRET, "n": 2}], "in": "r5b2c3d", "say": SECRET}},
    "plan": {"rev": 14, "rooms": 9, "guess": False, "stamp": SECRET}, "lit": {"named": "r5b2c3d", "also": ["r77aa01"]},
    "ago": {"r5b2c3d": 120}, "few": ["r5b2c3d"],
    "ears": {"can": True, "box": {"room": SECRET}, "offer": [SECRET], "leaving": [SECRET], "set": {"room": SECRET},
             "all": [{"letter": "b", "room": "Porch", "in": "r9e8d7c", "state": "on", "say": "It is connected.",
                      "place": SECRET, "well": 3}]}}


class Runs:
    running = True

    def live(self):
        return {"at": 1.0, "slot": None, "board": {}, "titles": {}, "parts": {"motion": EVERY}}


def test_a_dashboard_for_reading_only_says_on_or_off_and_which_ears_work(tmp_path):
    said = snapshot(Runs(), readonly=True)["parts"]["motion"]
    assert said == {"state": "ok", "why": "", "at": 1.0, "level": "none", "now": "on", "headline": "Switched on",
                    "ears": {"all": [{"room": "Porch", "state": "on", "say": "It is connected."}]}}
    web = make_web(tmp_path, {"motion": EVERY}, readonly=True)
    for path in ("/radar", "/radio", "/api/radio", "/", "/api/status"):
        page = web.get(path)
        assert page.status_code == 200 and SECRET not in page.text and "r5b2c3d" not in page.text, path
    assert "Porch" in web.get("/api/radio").text
    web = make_web(tmp_path / "full", {"motion": EVERY})   # the same with all rights: so the test would see it
    assert SECRET in web.get("/api/radio").text
