"""Who sent the disconnect frames: the access point, or somebody in its name? The first case
has the shape of a real recording: hundreds of them, all the access point's own."""
from __future__ import annotations

import random
import sqlite3
import struct

import pytest

from core.deauth import DLT_RADIOTAP, DLT_RAW, FORGED, OWN, UNCLEAR, judge
from core.kismetdb import parse_kismetdb

AP, PHONE, LAMP, ALL = "02:00:00:00:00:06", "02:00:00:00:00:21", "02:00:00:00:00:22", "FF:" * 5 + "FF"
BEACON, DISASSOC, DEAUTH = 8, 10, 12


def frame(kind, number, to=ALL, sender=AP, radiotap=False):
    raw = lambda mac: bytes.fromhex(mac.replace(":", ""))                       # noqa: E731
    out = (bytes([kind << 4, 0, 0, 0]) + raw(to) + raw(sender) + raw(sender)
           + struct.pack("<H", (number % 4096) << 4) + b"\x01\x00")
    return struct.pack("<BBHI", 0, 0, 8, 0) + out if radiotap else out


def air(seconds=30, kicks=6, first=3900, beacons=10, dlt=DLT_RAW):
    """An access point that beacons `beacons` times a second and throws somebody off `kicks`
    times a second, each time with four repeats nobody answers."""
    rows, number, tap = [], first, dlt == DLT_RADIOTAP
    for tick in range(seconds * 10):
        at = 1000 + tick / 10
        if tick % 10 < beacons:
            rows.append((at, -63, dlt, frame(BEACON, number, radiotap=tap)))
        number += 3                                        # and frames we did not hear
        if tick % 10 < kicks:
            rows += [(at + 0.05 + r / 1000, -63, dlt, frame(DEAUTH, number, LAMP, radiotap=tap))
                     for r in range(5)]
            number += 1
    return rows


def forged(rows, seconds=30, per_second=20, signal=-40, to=ALL, number=lambda n: n):
    return sorted(rows + [(1000.03 + n / per_second, signal, DLT_RAW, frame(DEAUTH, number(n), to))
                          for n in range(seconds * per_second)], key=lambda r: r[0])


@pytest.mark.parametrize("dlt", [DLT_RAW, DLT_RADIOTAP])
def test_the_access_point_itself(dlt):
    v = judge(air(dlt=dlt))[AP]                            # the counter wraps on the way
    assert v.verdict == OWN and v.frames == 900 and v.compared == v.fitting == 180
    assert v.receivers == {LAMP: 900} and v.broadcast == 0
    assert "not an attack" in v.words() and "180 of 180" in v.words()


def test_beacons_heard_only_at_the_start():
    """As a USB adapter did: the counter alone carries the rest."""
    rows = [r for r in air() if r[0] < 1005 or r[3][0] >> 4 != BEACON]
    v = judge(rows)[AP]
    assert v.verdict == OWN and v.compared == v.fitting == 180


@pytest.mark.parametrize("number", [lambda n: n, lambda n: 0, lambda n: 1700 + n,
                                    lambda n: random.Random(n).randrange(4096)],
                         ids=["own counter", "always 0", "own counter 2", "random"])
def test_a_forger(number):
    v = judge(forged(air(kicks=0), number=number))[AP]
    assert v.verdict == FORGED and "look forged" in v.words()
    near = judge(forged(air(kicks=0), number=number, signal=-63))[AP]     # just as strong
    assert near.verdict == FORGED                                         # to everybody
    one = judge(forged(air(kicks=0), number=number, signal=-63, to=PHONE))[AP]
    assert one.verdict == UNCLEAR            # some access points number beacons separately


def test_a_forger_beside_a_busy_access_point_is_not_called_harmless():
    assert judge(forged(air()))[AP].verdict != OWN


@pytest.mark.parametrize("rows", [
    [r for r in air() if r[3][0] >> 4 == DEAUTH],          # no beacon: nothing to compare with
    air(seconds=1, kicks=3)])
def test_too_little_to_tell(rows):
    v = judge(rows)[AP]
    assert v.verdict == UNCLEAR and "no proof of an attack" in v.words()


@pytest.mark.parametrize("rows", [
    [], [(1.0, None, DLT_RAW, None)], [(1.0, -5, DLT_RADIOTAP, b"\x00")],
    [(1.0, -5, DLT_RADIOTAP, b"\x00\x00\xff\xff" + b"x" * 40)], [(1.0, -5, 999, b"x" * 60)],
    [(1.0, -5, DLT_RAW, frame(DEAUTH, 1)[:20])]])
def test_junk(rows):
    assert judge(rows) == {}


def _kismetdb(path, rows):
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE packets (ts_sec INT, ts_usec INT, signal INT, dlt INT, packet BLOB)")
        db.executemany("INSERT INTO packets VALUES (?,?,?,?,?)",
                       [(int(t), round(t % 1 * 1e6), s, d, p) for t, s, d, p in rows])
        db.execute("CREATE TABLE alerts (ts_sec INT, header TEXT, devmac TEXT, json TEXT)")
        db.executemany("INSERT INTO alerts VALUES (1, ?, ?, '{}')",
                       [("DEAUTHFLOOD", AP), ("APSPOOF", AP)])
    return path


@pytest.mark.parametrize("rows, verdict, severity", [
    (air(), OWN, "low"), (forged(air(kicks=0)), FORGED, "high"), ([], UNCLEAR, "medium")])
def test_the_alert_is_rated_by_who_sent_them(tmp_path, rows, verdict, severity):
    got = {f["title"]: f for f in parse_kismetdb(_kismetdb(tmp_path / "a.kismet", rows)).findings}
    flood = got["Kismet alert: DEAUTHFLOOD"]
    assert flood["severity"] == severity and f"deauth:{verdict}" in flood["tags"]
    spoof = got["Kismet alert: APSPOOF"]                   # about something else
    assert spoof["severity"] == "high" and not any("deauth" in t for t in spoof["tags"])


def test_the_report_names_the_devices(tmp_path):
    from core.config import Config
    from plugins.blue.kismet_monitor import KismetMonitor
    from tests.blue.test_kismet_monitor import _ctx
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    store.add_asset("10.0.0.22", mac=LAMP, alive=True)
    KismetMonitor()._emit(ctx, parse_kismetdb(_kismetdb(tmp_path / "a.kismet", air())))
    (f,) = [f for f in store.findings() if "DEAUTHFLOOD" in f.title]
    assert f"They went to: {LAMP} (10.0.0.22) 900x." in f.detail
    assert store.get("wifi.deauth")[AP]["verdict"] == OWN
