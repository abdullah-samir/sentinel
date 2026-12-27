# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scenes in which the stand-in is compared with and without the addition.

An unknown program may read and write its line in many ways, use the Wi-Fi driver in any
order and leave little memory. Each scene takes one of these ways. What none of them shows is
written in README.md.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Dict, List

import tape as air
from chip import NO_BRAKE
from compare import Scene, calm


def typed(*lines: str) -> List[bytes]:
    """These lines, each with its end, one after the other."""
    return [line.encode() + b"\n" for line in lines]


TRACK, MOTION = f"guard track {air.PHONE}", f"guard motion on {air.ROUTER}"
OWN = f"guard own {air.ROUTER}"
ON, OFF, WAIT = typed("guard on", "guard off", "wait")
FLOOD = b"flood 6000 1500\n"

# Every command that the Pi can send, and the two of the kit.
COMMANDS = typed("guard status", "guard on", OWN, TRACK, MOTION, "guard waves on", "guard quick",
                 "guard fast", "guard proof", "guard slow", "guard track off", "guard motion off",
                 "guard waves off", "guard off")
KITS = typed("guard narrow", "guard keep")

# As people, scripts and slow programs type: in pieces, too long, broken, empty, glued together.
ODD = [
    *typed("status", "warm"), b"di", b"ag\n", *typed("guard status", "scan 10"), b"gu", b"ess\n",
    *typed("guard on", "search 10", "status", "diag", "g", "gua"), b"gu", b"ard status\n",
    *typed("guard"), b"x" * 200, b"\n", b"guard " + b"y" * 200 + b"\n",
    *typed("nonsense 1 2 3 4 5"), bytes(range(256)) + b"\n",
    *typed("xguard status", " guard status", "guard status\r"),
    b"diag\nguard status\nstatus\n", b"guard status\nguard status\nguard on\n",
    *typed("status\r"), b"\r\n\n\r",
    *typed("guard nonsense", "guard track nobody", "guard track FF:FF:FF:FF:FF:FF",
           "GUARD status", "guard  status", "guardian")]

HOME = tuple(air.home(40))
ASKED, ENDS = (tuple(air.everybody(24, ends=ends, moving=(air.LAMP,))) for ends in (False, True))
CROWD = tuple(air.crowd(12000))
# Short frames, for a chip that has no 4 KB left to take a long one in.
SMALL = tuple(replace(f, length=min(f.length, 200)) for f in HOME)
ALL = ("guard_status", "guard_count", "guard_beacons", "guard_track", "guard_motion",
       "guard_proof", "wifi_roster", "guard_live", "guard_line")
WAVES = ("guard_who", "guard_lines")
LOUD = "beat=700 det=60"
# The chip loses what comes while its queue is full. The emulator does so only when asked to.
LOSES = ("-global", "driver=esp32s3_soc.uart,property=rx-overflow,value=on")
TALKS = ("guard_status", "guard_track")

SHORT = [*typed("status", "guard status"), ON, FLOOD, b"di", b"ag\n", *typed("search 10"),
         b"x" * 60 + b"\n", *typed(f"guard track {air.ROUTER}"), b"status\nguard status\ndiag\n",
         *typed("scan 10"), b"gua", b"rd status\n", *typed("search 7"), WAIT, OFF, *typed("status")]


def _wifi() -> List[bytes]:
    """The old program does everything with its Wi-Fi that a program can do, once while the
    addition is off, once while it is on, and the addition goes on and off in between. Frames
    are played only between two changes: which ones the old callback must get is then certain."""
    some = b"flood 400 1500\n"
    changes = typed("wifi twice", "wifi second", "wifi first", "wifi off", "wifi on")
    filters = typed("wifi filter 1", "wifi filter 4", "wifi filter 7", "wifi ctrl 0x08000000",
                    "wifi filter 2", "wifi ctrl 0", "wifi filter 0x10", "wifi filter 0x20",
                    "wifi filter 0x4D", "wifi filter 8", "wifi filter 5")
    changes += filters + typed("wifi none", "wifi first", "wifi down", "wifi up",
                               "wifi channel 11", "wifi channel 6")
    out = [b"play 300\n", WAIT]
    for change in changes:
        out += [change, some, WAIT]
    waves = typed("guard waves on")                  # it asks for one kind of frames more
    out += [ON, *waves]
    for k, change in enumerate(changes):
        out += [*waves * (k % 4 == 0), change, some, WAIT]
    for change in filters:                           # changed while on, looked at while off
        out += [ON, *waves, change, some, WAIT, OFF, some, WAIT]
    return out + [ON, b"flood 3000 3000\n", OFF, WAIT, ON, b"flood 3000 3000\n", WAIT]


def _on_off() -> List[bytes]:
    """The filter becomes narrow again while frames still wait in the driver's queue."""
    return [b"flood 60000 3000\n", *[ON, OFF] * 100, WAIT, *typed("status")]


def _warm() -> List[bytes]:
    """The old program reads the temperature of the chip with the system's own driver, which exists
    only once: after the addition has done so (before it: scene "everything"), while it is off,
    while it is on, at the same moments. What it reads must be what it reads alone, and the
    addition must say the same degrees. Below 70: from there on it takes a fall by more than 14
    degrees within seconds, which no chip knows, for another range of the sensor."""
    later = typed("rest 5200")                       # it reads at most once in five seconds
    out = [*later, *typed("guard status")]
    for heat in (53, 69, 34):
        out += [*typed(f"heat {heat}", "warm"), *later, *typed("guard status", "warm"),
                b"warm\nguard status\nwarm\n" * 3, ON, FLOOD, *typed("warm"), *later,
                b"guard status\nwarm\n" * 3, WAIT, OFF]
    return out


def _quick() -> List[bytes]:
    """Ten lines a second beside everything that the old program says in one piece."""
    talk = typed("search 10", "scan 10", "status", "search 7", "diag")
    return [ON, *typed(TRACK, "guard quick"), b"flood 9000 1500\n", *talk, *talk,
            *typed("guard quick"), *talk, *talk, WAIT, *typed("guard quick"), OFF, *talk]


def _speed() -> List[bytes]:
    """The line becomes faster and slower beside everything that the old program says: asked for,
    by itself when nobody was heard at the new speed (1.5 s) or nobody asks any more (10 s), with
    ``guard off``, and when the old program sets the speed itself or opens its line anew.
    ``speeds`` stands before and after each of the times that must end by themselves. When the Pi
    is busy the board may be, too, and say "not now": so everything is asked more than once. And
    the first of those times begins only when it has surely gone back: a ``guard slow`` that had
    to wait is over as soon as the next ``guard fast`` comes."""
    talk = typed("search 10", "status")
    fast, slow = typed("guard fast", "guard slow")
    return [ON, *typed("watch", TRACK, "guard quick"), b"flood 20000 1000\n",
            fast, fast, *talk, fast, *talk, slow, *talk,
            *[fast, slow] * 5, *typed("quiet 1"), slow, slow, *typed("rest 2000", "speeds"),
            *[fast, *typed("rest 8000", "speeds")] * 3,
            *[fast] * 8, *typed("search 10", "rest 12000", "speeds", "quiet 0"), *talk,
            fast, fast, *talk, OFF, *talk, fast, slow, ON,
            fast, fast, *typed("baud 115200"), *talk, fast, fast, *typed("port 50", "rest 600"),
            fast, *talk, slow,
            *typed("rest 2000", "speeds"), WAIT]


def _waves() -> List[bytes]:
    """The waves of everybody beside what the old program says: on the usual line, on the faster one
    and back, with the movement of one access point and without, off and on again, and at the end
    nobody asks for them any more."""
    talk = typed("search 10", "status")
    on, off, fast, slow, rest = typed("guard waves on", "guard waves off", "guard fast",
                                      "guard slow", "rest 2000")
    return [on, ON, *typed(OWN), on, b"play %d\n" % len(ASKED), *talk, rest, fast, fast, rest,
            *talk, *typed("guard waves on -40"), fast, rest, *typed(MOTION, "guard quick"), fast,
            *talk, off, on, fast, rest, *talk,
            *typed("guard motion off"), fast, rest, slow, *talk, WAIT, on,
            *typed("rest 21000", "guard status"), on, OFF, ON, OFF]


def _long(rounds: int) -> List[bytes]:
    out = [ON, *typed(TRACK, MOTION), b"flood %d 1500\n" % (rounds * 800)]
    others = typed("status", "guard status", "scan 5", "guard proof", "guard quick", "guard fast",
                   "nonsense", "diag", "warm")
    for k in range(rounds):
        out += [b"search 10\n", others[k % len(others)]]
    return out + [WAIT, OFF]


def scenes() -> Dict[str, Scene]:
    every = [
        # It stays on until the last of the 20,000 frames: one that is lost must show.
        Scene("everything", [*ODD, ON, b"flood 20000 2000\n", *typed("search 7"),
                             b"search 8\nsearch 9\n", *COMMANDS[:-1], *KITS, WAIT, OFF,
                             *typed("status")],
              LOUD + " usb=1", CROWD),
        Scene("all lines", [ON, *typed(OWN, TRACK, MOTION, "guard quick"),
                            b"play %d\n" % len(HOME),
                            *typed("guard proof", "search 10"), WAIT,
                            *typed("guard fast", "guard proof", "guard fast", "guard slow",
                                   "rest 32000")],
              "beat=2000 det=400", HOME, ALL),
        Scene("two tasks mix", [*SHORT, ON, *typed("search 10"), FLOOD,
                                *typed("search 9", "guard status"), WAIT],
              LOUD + " whole=0", CROWD, ("guard_status",)),
        Scene("no brake", [*ODD, *SHORT], "beat=50 det=5", CROWD, speed=NO_BRAKE),
        Scene("Wi-Fi changes", _wifi(), "beat=2000 det=500", CROWD, settle=0.05),
        Scene("on and off 100 times", _on_off(), "beat=700 det=200", CROWD, settle=0.05),
        Scene("it reads the temperature too", _warm(), "beat=700 det=200", CROWD,
              ("guard_status", "guard_count")),
        Scene("ten lines a second", _quick(), LOUD, CROWD, ("guard_status", "guard_live")),
        Scene("another speed", _speed(), LOUD, CROWD, ("guard_line", "guard_live"),
              settle=0.1),
        Scene("everybody's waves", _waves(), "beat=2000 det=400", ASKED, WAVES, settle=0.1),
        calm(Scene("everybody's waves, stamped at the end", _waves(), "beat=2000 det=400", ENDS,
                   (*WAVES, "guard_raw"), settle=0.1)),
        Scene("no callback at first", [ON, FLOOD, WAIT, *typed("wifi first"), FLOOD, WAIT, OFF,
                                       FLOOD, WAIT], LOUD + " nocb=1", CROWD),
        Scene("setup never ends", SHORT, LOUD + " stay=1", CROWD, TALKS),
        Scene("line closed and opened", [ON, FLOOD, *typed("port 50", "status", "guard status",
                                                           "port 5", "port 1", "port 200",
                                                           "search 10"), WAIT],
              "beat=700 det=100000", CROWD, settle=0.6),
        Scene("console is busy", [ON, FLOOD, WAIT, b"busy 4000\n" + b"guard status\n" * 3
                                  + b"status\n" * 50 + b"z" * 211 + b"\n",
                                  15.0, *typed("", "status"), WAIT],
              LOUD, CROWD, options=LOSES, loses_input=9 + 16 + 5 + 10 + 256),
    ]
    for way, voice, what in (("b", "sss", "in blocks"), ("p", "sus", "with peek"),
                             ("c", "sts", "by an event"), ("d", "uuu", "waits for ever"),
                             ("q", "uuu", "by the length of the event")):
        every.append(Scene(f"reads {what}", SHORT, f"{LOUD} read={way} voice={voice}", CROWD,
                           TALKS))
    for voice, what in (("ppp", "printf"), ("www", "write"), ("lll", "esp_log_write"),
                        ("ttt", "uart_tx_chars"), ("spu", "three ways at once")):
        every.append(Scene(f"writes with {what}", SHORT, f"{LOUD} voice={voice}", CROWD, TALKS))
    every += [
        Scene("writes into a queue of the driver", SHORT, LOUD + " buffer=1024", CROWD, TALKS),
        Scene("no driver at all", SHORT, LOUD + " read=g voice=pwp", CROWD, silent=True),
    ]
    for free, frames in ((60000, CROWD), (40000, CROWD), (20000, CROWD), (8000, SMALL)):
        every.append(Scene(f"{free} bytes free", [*SHORT, *COMMANDS], f"{LOUD} leave={free}",
                           frames, stays_off="memory"))
    every += [
        Scene("100000 bytes free", [*SHORT, *COMMANDS], LOUD + " leave=100000", CROWD, TALKS),
        Scene("memory in small pieces", [*SHORT, *COMMANDS], LOUD + " holes=20000", CROWD,
              stays_off="memory"),
        Scene("memory goes later", [ON, FLOOD, WAIT, b"flood 20000 1500\n",
                                    *typed("search 10", "status", "guard status"), WAIT,
                                    *typed("status")], LOUD + " late=6000 leave=14000", CROWD),
        Scene("long", _long(60), LOUD, CROWD, tuple(k for k in ALL if k != "guard_motion")),
    ]
    return {s.name: s for s in every}


QUICK = ("everything", "all lines", "two tasks mix", "Wi-Fi changes", "another speed",
         "everybody's waves")
