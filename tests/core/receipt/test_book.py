# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The book: from the lines of the witness to the record of the receipt."""
from __future__ import annotations

import json

import pytest

from core.receipt import book as book_mod
from core.receipt.book import Book
from core.receipt.places import Places

SCAN, PAGES = 77, 5
LAN = ["192.0.2.0/24"]
A, B, FAR = "192.0.2.7", "192.0.2.8", "198.51.100.1"


def sent(address, kind="knock", packets=1, *, port=80, size=None, card="wlan0", group=SCAN,
         program="nmap", for_scan=0, name=0):
    return [address, kind, port, packets, packets * 60 if size is None else size, card, group,
            program, for_scan, name]


def line(second, *rows, heard=None, cards=None, blind=()):
    return {"second": second, "sent": list(rows), "heard": heard or {}, "cards": cards or {},
            "blind": list(blind)}


def new(start=100.0, scope=LAN, **more):
    more.setdefault("sender", {PAGES: ("dashboard", "Its own pages")}.get)
    return Book(Places(scope, LAN), SCAN, start, **more)


def record(book, **more):
    r = book.record(1_000_000_000, **more)
    t = r["total"]
    assert t["packets"] == r["lost"] + sum(
        t[k] for k in ("to_devices", "to_empty", "to_all", "lookups", "outside"))
    assert t["packets"] == sum(r["kinds"].values()) == sum(p["packets"] for p in r["programs"])
    json.dumps(r)
    return r


@pytest.mark.parametrize("full, silent", [(False, True), (True, False)])
def test_when_the_table_was_full_nobody_fell_silent(full, silent):
    book = new()
    for second in range(100, 160):
        book.add(line(second, sent(A, packets=3),
                      heard={A: 3} if second < 105 else {"": 40} if full else {}))
    (device,) = record(book)["devices"]
    assert bool(device["silent"]) is silent


def test_every_packet_has_its_place():
    book = new(routers=lambda: {"192.0.3.1"}, modules=[(100.0, "red.recon_nmap")])
    book.add(line(100, sent(A, packets=300), sent(A, "ping", 2, port=0, program="ping"),
                  sent(B, "who_has", 3, port=0, program="", group=0, for_scan=1),
                  sent("192.0.2.255", "udp", 4), sent("", "other", 1),
                  sent(FAR, "udp", 5, port=53, name=1), sent(FAR, "knock", 6, port=443),
                  sent("192.0.3.1", "who_has", 1, port=0), heard={A: 290},
                  cards={"wlan0": 322, "eth0": 0}))
    r = record(book)
    assert r["total"] == {
        "packets": 322, "bytes": 322 * 60, "to_devices": 302, "to_empty": 3, "to_all": 5,
        "lookups": 6, "outside": 6,
        "busiest": {"packets": 322, "at": "2001-09-09T01:48:20Z", "module": "red.recon_nmap"}}
    assert r["verdict"] == "outside" and r["state"] == "ok" and r["version"] == 1
    assert r["kinds"] == {"who_has": 4, "ping": 2, "knock": 306, "tcp": 0, "udp": 9, "other": 1}
    assert r["empty"] == {"addresses": 1, "packets": 3}
    (device,) = r["devices"]
    assert device["ip"] == A and device["packets"] == 302 and device["heard"] == 290
    assert device["kinds"]["knock"] == 300 and device["kinds"]["ping"] == 2
    assert (device["busiest"], device["busiest_module"]) == (302, "red.recon_nmap")
    assert r["outside"] == [{"address": FAR, "port": 443, "kind": "knock", "program": "nmap",
                             "module": "red.recon_nmap", "packets": 6,
                             "first": "2001-09-09T01:48:20Z", "why": ""}]
    assert r["programs"][0] == {"name": "nmap", "packets": 317}
    assert {"name": "the system itself", "packets": 3} in r["programs"]
    assert r["cards"] == [{"iface": "wlan0", "counted": 322, "card": 322}]


@pytest.mark.parametrize("rows, verdict", [
    ([], "listened"),
    ([sent(A, group=PAGES), sent(FAR, group=PAGES)], "listened"),
    ([sent(A)], "inside"), ([sent("224.0.0.251")], "inside"),
    ([sent(A), sent(FAR, "udp", port=53, name=1)], "lookups"),
    ([sent(FAR, "udp", port=53, name=1), sent(FAR)], "outside")])
def test_the_verdict(rows, verdict):
    book = new()
    book.add(line(100, *rows))
    assert record(book)["verdict"] == verdict


def test_an_address_question_to_a_stranger_next_door_left_the_scope():
    """Only the way to the router is excused, and only as a question for its address."""
    book = new(scope=["192.0.2.0/28"], routers=lambda: {"192.0.2.129"})
    book.add(line(100, sent("192.0.2.130", "who_has"), sent("192.0.2.129", "ping")))
    assert record(book)["total"]["outside"] == 2


def test_what_the_box_sent_for_others_is_told_apart():
    book = new()
    book.add(line(100, sent(A, packets=10), sent(A, "ping", 4, group=PAGES),
                  sent(FAR, "tcp", 50, group=PAGES, size=70_000), heard={A: 9, FAR: 40, B: 3},
                  cards={"wlan0": 64}))
    r = record(book)
    assert r["total"]["packets"] == 10 and r["devices"][0]["others"] == 4
    assert r["own"] == [{"key": "dashboard", "label": "Its own pages", "packets": 54,
                         "bytes": 70_240}]
    assert r["cards"] == [{"iface": "wlan0", "counted": 64, "card": 64}]
    assert [d["ip"] for d in r["devices"]] == [A]           # B was heard, but nobody asked it


def test_steps_and_seconds_belong_to_the_module_that_worked_longest():
    modules = []
    book = new(100.0, modules=modules)
    modules += [(100.5, "red.recon_nmap"), (102.2, "red.detect"), (102.9, "red.nse_enum"),
                (104.1, "red.recon_nmap")]
    for second, n in zip(range(100, 106), (1, 10, 100, 20, 30, 40)):
        book.add(line(second, sent(A, packets=n), heard={A: 1}))
    r = record(book)
    assert r["steps"] == [
        {"module": "red.recon_nmap", "packets": 80, "seconds": 3, "busiest": 40},
        {"module": "red.detect", "packets": 100, "seconds": 1, "busiest": 100},
        {"module": "red.nse_enum", "packets": 20, "seconds": 1, "busiest": 20}]
    assert r["timeline"] == {"step": 1, "packets": [1, 10, 100, 20, 30, 40],
                             "modules": ["", "red.recon_nmap", "red.detect", "red.nse_enum"],
                             "module": [0, 1, 2, 3, 1, 1]}
    assert r["total"]["busiest"]["module"] == "red.detect"
    assert (r["from"], r["to"], r["seconds"]) == ("2001-09-09T01:48:20Z", "2001-09-09T01:48:26Z", 6)


def test_a_long_scan_has_at_most_600_steps_and_loses_nothing():
    book = new()
    for second in range(100, 100 + 7300):
        book.add(line(second, sent(A, packets=second % 3)))
    r = record(book)
    line_ = r["timeline"]
    assert line_["step"] == 13 and len(line_["packets"]) == len(line_["module"]) == 562
    assert sum(line_["packets"]) == r["total"]["packets"]


def test_the_module_is_counted_from_the_middle_of_a_second_and_the_end_is_exact():
    book = new(100.25)
    book.add(line(100, sent(A)))
    book.add(line(101, sent(A)))
    assert record(book, end=101.75)["seconds"] == 2         # 1.5, and never 0
    assert record(new(100.9), end=101.0)["seconds"] == 1


def test_a_second_may_be_told_in_two_lines():
    book = new()
    book.add(line(100, sent(A, packets=10)))
    book.add(line(101, sent(A, packets=12)))
    book.add(line(100, sent(A, packets=5)))
    assert book.now() == {"packets": 27, "devices": 0, "now": 12, "busiest": 15, "outside": 0,
                          "lookups": 0}


def test_devices_are_counted_once_whoever_speaks_first():
    book = new()
    book.add(line(100, sent(A), heard={B: 1}))
    book.add(line(101, sent(B), heard={A: 1}))
    book.add(line(102, sent(B), sent(A), heard={A: 1, B: 1}))
    assert book.now()["devices"] == 2 == len(record(book)["devices"])


def test_packets_without_details_are_counted_and_said():
    book = new()
    book.add(line(100, sent(A, packets=3), sent("", "", 500, port=0, program="")))
    r = record(book)
    assert r["total"]["packets"] == 503 and r["lost"] == book.lost == 500


def test_a_silent_device_has_its_picture():
    book = new()
    for second in range(100, 200):
        book.add(line(second, sent(A, packets=5), sent(B, packets=5),
                      heard={A: 5} if second < 130 else {A: 5, B: 5} if second > 160 else {B: 1}))
    devices = {d["ip"]: d for d in record(book)["devices"]}
    silent = devices[A]["silent"]
    assert silent["back"] and silent["seconds"] == 32 and silent["asked"] == 31 * 5
    assert silent["from"] == "2001-09-09T01:48:49Z" and [0, 5, 5] in silent["points"]
    assert devices[B]["silent"] is None


def test_asking_at_other_companies_was_ticked_for_the_scan():
    book = new(external=True, modules=[(100, "red.nse_enum"), (101, "red.pd_scan")])
    book.add(line(100, sent(FAR, port=43), sent(FAR, port=44, program="httpx")))
    book.add(line(101, sent(FAR, port=45)))
    assert {o["port"]: o["why"] for o in record(book)["outside"]} == {
        43: "external_checks", 44: "", 45: ""}


def test_a_hostile_name_of_a_program():
    book = new()
    book.add(line(100, sent(FAR, program="\x1b[2J<b>\n"), sent(A, program="")))
    r = record(book)
    assert r["outside"][0]["program"] == "[2J<b>"


def test_the_limits_hold_and_the_totals_stay_right():
    book = new(scope=["10.0.0.0/8"])
    many = [sent(f"10.1.{i // 250}.{i % 250 + 1}", packets=1 + i % 9) for i in range(3000)]
    far = [sent(f"198.51.100.{i % 200}", port=i) for i in range(2500)]
    own = [sent(A, group=1000 + i) for i in range(30)]
    book._sender = lambda n: (f"unit:{n}", f"{n}")
    for second in range(100, 260):
        hears = {row[0]: 1 for row in many} if second < 130 else {}
        book.add(line(second, *many[: 40 if second > 130 else None], heard=hears))
    book.add(line(261, *far, *own))
    r = record(book)
    assert len(json.dumps(r)) <= book_mod.ROOM
    assert len(r["devices"]) + r["devices_more"] == 3000
    assert len(r["outside"]) == 40 and r["outside_more"] > 1900 and len(r["own"]) == 12
    assert r["total"]["outside"] == 2500
    silent = [d for d in r["devices"] if d["silent"]]
    assert len(silent) == 40                                # they stay, whatever else has to go
    assert sum(bool(d["silent"]["points"]) for d in silent) == 5


def test_a_line_that_is_damaged_raises_for_the_reader_to_notice():
    for bad in ({}, {"second": "x", "sent": [], "heard": {}, "cards": {}, "blind": []},
                line(100, [A, "knock"]), {**line(100), "sent": None}):
        with pytest.raises((KeyError, TypeError, ValueError)):
            new().add(bad)
