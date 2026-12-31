# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ear's real program in the emulator, scene by scene. See ../README.md.

    run.py                     builds what is missing, plays every scene but the hour, one after
                               the other: about a quarter of an hour on a quiet Pi
    run.py waves falls         only these
    run.py hour                the long one: sixty minutes of floods
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import subprocess
import sys
import time
import zlib
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, List

from home import (BOOK_AT, EAR, EAR_IP, ROUTER_IP, Box, Ear, chip, flash, invented, outpost,
                  recording, settings, udp)

OUT = Path(os.environ.get("EAR_BENCH") or Path.home() / ".cache/ear-bench")
#: The programs: the ear's own, the next one that the box could send, and one for which few frames
#: are too many already, because the emulator never comes near the real limit.
KINDS = {"one": [], "two": ["-DEAR_PROGRAM=2", "-DEAR_TRIAL_MS=40000"],
         "soon": ["-DEAR_FLOOD=40"]}
DOGS = [f"-Wl,--wrap=esp_task_wdt_impl_timer_{what}" for what in ("feed", "reconfigure")]
HERE = Path(__file__).resolve().parent
#: ... and one with Espressif's Wi-Fi library in place of the invented one.
REAL = [str(HERE / "real.cpp"), *(f"-Wl,--wrap=esp_wifi_{what}"
                                  for what in ("init", "set_country", "set_config", "start"))]
SCENES: Dict[str, Callable[[], None]] = {}


def scene(play: Callable[[], None]) -> Callable[[], None]:
    SCENES[play.__name__.replace("_", " ")] = play
    return play


def say(*words: object) -> None:
    print("   ", *words, flush=True)


def build() -> None:
    newest = max(f.stat().st_mtime for f in [*EAR.glob("src/*"), *EAR.glob("test/emulator/*.cpp"),
                                             EAR / "test/wave.h", EAR / "build.sh"])
    ways = {name: ("net80211 pp", [str(HERE / "wifi.cpp"), *DOGS, *flags])
            for name, flags in KINDS.items()}
    for name, (without, flags) in dict(ways, real=("", REAL)).items():
        if (OUT / name / "ear.bin").exists() and \
                (OUT / name / "ear.bin").stat().st_mtime > newest:
            continue
        print(f"builds {name}", flush=True)
        done = subprocess.run([str(EAR / "build.sh"), str(OUT / name), *flags],
                              env=dict(os.environ, WITHOUT=without), capture_output=True, text=True)
        if done.returncode:
            raise SystemExit((done.stdout + done.stderr)[-3000:])


FRAMES = recording()
TAPE = invented.tape.tape(FRAMES)


def board(sector: bytes = b"", name: str = "one") -> Ear:
    return Ear(bytes(flash(OUT / name, sector or settings(), TAPE)), Box())


def board_with_two() -> Ear:
    """As an update leaves it (the scene of that name shows it): program 2 lies in the second place,
    and the boot program shall try it."""
    image = flash(OUT / "one", settings(), TAPE)
    new = (OUT / "two/ear.bin").read_bytes()
    image[0x190000:0x190000 + len(new)] = new
    number, fresh = struct.pack("<I", 2), 0
    image[0xF000:0xF020] = number + b"\xff" * 20 + struct.pack(
        "<II", fresh, zlib.crc32(number, 0xFFFFFFFF))
    return Ear(bytes(image), Box())


def true_waves(ear: Ear, since: int = 0, by_air: bool = True) -> List[outpost.Wave]:
    """Every wave after packet ``since`` is compared with the truth. In a restart the recording
    begins again, so each life is looked at alone."""
    truth = invented.Air(FRAMES)
    for got in ear.waves[since:]:
        wrong = truth.wrong(got.says, late=0 if by_air else 10 ** 12)
        assert not wrong, wrong[:3]
    return [w for g in ear.waves[since:] for w in g.says.waves]


def notes(ear: Ear) -> List[tuple]:
    """What stands in the book of its starts: starts, reason, slot, program, falls, how, cause."""
    book = ear.image.read_bytes()[BOOK_AT:BOOK_AT + 4096]
    out = []
    for at in range(0, 4096, 64):
        n = book[at:at + 64]
        if n[:4] == b"EAR1":
            number = int.from_bytes
            out.append((number(n[8:12], "little"), outpost.REASONS[n[12]], n[13],
                        number(n[14:16], "little"), n[56], number(n[20:24], "little"),
                        number(n[24:28], "little"), n[48:56].rstrip(b"\0")))
    return out


def restarts(ear: Ear) -> List[str]:
    """Why it began, but for "alone": on a busy Pi the invented air can pause for more than three
    seconds, and then the ear does what it should."""
    began = [line["say"].split()[1] for line in ear.lines if line["say"].startswith("began")]
    return [reason for reason in began if reason != "alone"]


# --------------------------------------------------------------------------- #
@scene
def waves() -> None:
    """From the first power to true waves."""
    with board() as ear:
        def heard() -> Counter:
            return Counter((w.number, outpost.HOWS[w.how])
                           for g in ear.waves for w in g.says.waves)

        # The names of the devices come in the short moments in which the ear learns them.
        assert ear.turn(300, lambda: {n for n, _ in heard()} == set(invented.NUMBERS.values()) - {2}
                        and {h for _, h in heard()} == set("trdn")), heard()
        ear.turn(10)
        say(len(true_waves(ear)), "waves, every one is true:", dict(heard()))
        state = ear.states()[-1]
        assert (state.program, state.reason, state.slot, state.starts, state.list) == (
            1, 0, 0, 1, 1)
        assert state.measured > state.sent > 50 and state.channel == 6 and state.rssi == -53
        assert [line["say"] for line in ear.lines] == [
            "began power 1", "joined", "address", "talks", "waves"]
        say("milliseconds after power:", {line["say"]: line["ms"] for line in ear.lines})
        say("packets of the network:", dict(ear.count))
        assert notes(ear) == [(1, "power", 0, 1, 0, 0, 0, b"")]


@scene
def no_settings() -> None:
    """Nothing written, or a damaged sector: the radio is never switched on."""
    good = settings()
    for sector in (b"\xff" * 4096, good[:70] + bytes([good[70] ^ 1]) + good[71:]):
        with board(sector=sector) as ear:
            assert ear.turn(60, lambda: ear.says("no settings") >= 2)
            assert not ear.count and not ear.got and len(ear.lines) == ear.says("no settings")
            assert "Lab-WiFi" not in ear.said and "invented" not in ear.said
    say("one line on USB, and nothing in the air")


@scene
def the_real_library() -> None:
    """Espressif's own library takes what we ask of it, as far as that goes without a radio."""
    with board(name="real") as ear:
        assert ear.turn(60, lambda: "REAL start " in ear.said), ear.said[-300:]
        said = {what: (int(result), int(room)) for what, result, room in
                re.findall(r"REAL (\w+) (-?\d+) (\d+)", ear.said)}
        assert not any(result for result, _ in said.values()), said
        say(f"free before it {said['before'][1]}, it takes {said['before'][1] - said['init'][1]}, "
            f"when the radio is switched on {said['start'][1]} are left")


@scene
def the_box_goes_and_comes() -> None:
    with board() as ear:
        ear.talks()
        ear.answers = False
        n = len(ear.waves)
        ear.turn(45)
        last = ear.waves[-1].ms
        assert len(ear.waves) > n and last < ear.got[-1].ms - 5000, "no waves without a RATE"
        assert ear.turn(90, lambda: ear.got[-1].head.kind == outpost.HELLO)
        assert ear.turn(90, lambda: ear.got[-1].to == "192.0.2.255"), "it asks everybody"
        say("silent box: no waves any more, then hello, then hello to everybody")
        ear.box, ear.answers = Box(), True
        ear.talks()
        say("a box that was started again is found")
        ear.tell(ear.box.who())
        before = ear.box.its
        assert ear.turn(30, lambda: ear.box.its != before)
        ear.talks()
        say("WHO is answered with a new hello")


@scene
def the_access_point_goes_and_comes() -> None:
    with board() as ear:
        ear.talks()
        ear.order("away 1")
        n = ear.says("refused")
        assert ear.turn(60, lambda: ear.says("refused") >= n + 2)
        ear.order("away 0")
        ear.turn(20)
        ear.talks()
        assert restarts(ear) == ["power"], "no fall, no hang"
        say("it is there again; refused", ear.says("refused"), "times, began", ear.says("began"))


@scene
def silence() -> None:
    """Connected, but nothing is heard of the access point: the Wi-Fi begins anew, then the
    board."""
    with board() as ear:
        ear.talks()
        ear.order("silent 1")
        assert ear.turn(60, lambda: ear.says("joined") >= 2), "the Wi-Fi begins anew"
        assert ear.says("began") == 1
        ear.air = "silent 0"
        assert ear.turn(90, lambda: ear.says("began alone") == 1), "... and then the board"
        ear.air = "air 1"
        ear.order("air 1")
        ear.talks()
        assert ear.states()[-1].reason == outpost.REASONS.index("alone")
        say(notes(ear))


@scene
def falls() -> None:
    """Planted faults: each time it begins anew by itself, says why, and measures again."""
    with board() as ear:
        ear.talks()
        starts = 1
        for what, reason in (("fault", "fell"), ("abort", "fell"), ("wifi", "hung"),
                             ("dark", "hung"), ("stuck", "hung")):
            true_waves(ear)
            ear.waves.clear()
            ear.order(f"worst {what}")
            starts += 1
            assert ear.turn(90, lambda: len(restarts(ear)) == starts), what
            ear.waves.clear()
            ear.talks()
            state = ear.states()[-1]
            assert restarts(ear)[-1] == reason and state.starts == ear.says("began"), state
            first, *_, last = [line["ms"] for line in ear.lines[-5:]]
            say(f"{what}: {reason}, note {notes(ear)[-1]}, waves {last - first} ms after its "
                "first word")


@scene
def update() -> None:
    """A new program over a bad way, its trial, and that it stays after a power cut. Half a megabyte
    through the emulator's serial line takes five to ten minutes on a busy Pi."""
    new = (OUT / "two/ear.bin").read_bytes()
    with board() as ear:
        ear.talks()
        ear.update = (outpost.Update(2, len(new), 1024, hashlib.sha256(new).digest()), new)
        ear.lose = .02
        began = time.monotonic()
        assert ear.turn(1200, lambda: ear.says("began update")), ear.got[-3:]
        gives = sum(g.head.kind == outpost.GIVE for g in ear.got)
        say(f"{len(new)} bytes in {time.monotonic() - began:.0f} s, asked {gives} times")
        ear.lose = 0
        ear.talks()
        assert ear.turn(30, lambda: ear.states()[-1].slot == 1)
        hello = next(g.says for g in ear.got
                     if g.head.kind == outpost.HELLO and g.says.program == 2)
        assert (hello.slot, outpost.REASONS[hello.reason]) == (129, "update")
        ear.stop()                             # the power goes
        ear.start()
        ear.waves.clear()
        ear.talks()
        state = ear.states()[-1]
        assert (state.program, state.slot) == (2, 1), state
        assert restarts(ear) == ["power", "update", "power"], ear.lines
        say("program 2 stays:", notes(ear))


@scene
def back_after_silence() -> None:
    """A new program that does not find the box goes, and the old one is there again."""
    with board_with_two() as ear:
        def on(line: dict) -> None:
            ear.answers = line["program"] == 1
        ear.on_line = on
        assert ear.turn(60, lambda: ear.says("joined")) and ear.lines[-1]["program"] == 2
        assert ear.turn(200, lambda: ear.lines[-1]["program"] == 1)
        ear.waves.clear()
        ear.talks()
        state = ear.states()[-1]
        assert (state.program, state.slot, outpost.REASONS[state.reason]) == (1, 0, "update")
        say(notes(ear))
        assert [n[3] for n in notes(ear)] == [2, 1]


@scene
def back_after_falls() -> None:
    """A new program that falls gets two more tries; a power cut is no fall."""
    with board_with_two() as ear:
        def on(line: dict) -> None:
            if line["program"] == 2 and line["say"] == "joined":
                ear.order("worst abort")
        ear.on_line = on
        assert ear.turn(120, lambda: ear.says("began fell") == 1)
        ear.stop()
        ear.start()
        assert ear.turn(200, lambda: ear.lines[-1]["program"] == 1), ear.lines[-4:]
        ear.waves.clear()
        ear.talks()
        assert ear.states()[-1].program == 1
        two = [n for n in notes(ear) if n[3] == 2]
        say(two)
        assert [n[4] for n in two] == [0, 1, 1, 2, 3]


@scene
def power_cut_while_it_writes() -> None:
    new = (OUT / "two/ear.bin").read_bytes()
    with board() as ear:
        ear.talks()
        ear.update = (outpost.Update(2, len(new), 1024, hashlib.sha256(new).digest()), new)
        for k in range(3):
            n = len(ear.got)
            assert ear.turn(150, lambda: len({
                g.says.first for g in ear.got[n:] if g.head.kind == outpost.GIVE}) > 2)
            ear.stop()
            ear.start()
            assert ear.turn(60, lambda: ear.says("began power") == k + 2)
            assert ear.lines[-1]["program"] == 1
        # And one whose sum is right but that is no program: it never starts.
        junk = bytes(20_000)
        ear.update = (outpost.Update(3, len(junk), 1024, hashlib.sha256(junk).digest()), junk)
        ear.turn(40)
        assert restarts(ear) == 4 * ["power"], ear.lines
        ear.waves.clear()
        ear.talks()
        assert ear.states()[-1].program == 1
        say("three power cuts and a file that is no program: still the old one, still waves")


@scene
def forget() -> None:
    with board() as ear:
        ear.talks()
        sector = slice(outpost.SETTINGS_AT, outpost.SETTINGS_AT + 4096)
        ear.tell(ear.box.says(outpost.FORGET))
        assert ear.turn(60, lambda: ear.says("no settings"))
        n = ear.count["ear"]
        ear.turn(10)
        assert ear.count["ear"] == n, "nothing is said any more"
        ear.stop()
        after = ear.image.read_bytes()
        assert after[sector] == b"\xff" * 4096
        assert b"an invented one" not in after and bytes(range(32)) not in after
        say("no trace of the password or the key in the whole flash")
        ear.start()


@scene
def too_many_frames() -> None:
    """It takes only what it needs to stay, for ten seconds, and tries again: it neither falls nor
    leaves the network, and when it is calm again it measures as before."""
    with board(name="soon") as ear:
        def on(line: dict) -> None:
            if line["say"].startswith("began"):
                ear.order("rate 20")
        ear.on_line = on
        ear.talks()

        def waves_a_second(seconds: float) -> float:
            n = len(ear.waves)
            ear.turn(seconds)
            return sum(len(g.says.waves) for g in ear.waves[n:]) / seconds

        before, played = waves_a_second(20), ear.counts()[0]
        ear.order("rate 1000")
        ear.turn(3)
        flood = waves_a_second(40)
        played = (ear.counts()[0] - played) / 43
        ear.order("rate 20")
        ear.turn(15)
        after = waves_a_second(20)
        say(f"calm {before:.1f} waves/s, with {played:.0f} frames/s {flood:.1f}, calm again "
            f"{after:.1f}")
        assert restarts(ear) == ["power"], ear.lines
        assert flood < played / 10 and after > before / 2


def _junk(ear: Ear, chance) -> None:
    """Whoever is in the home's Wi-Fi sends it what looks like the box's packets."""
    head = outpost.Head(chance.choice([b"W", b"Q", b"L", b"R", b"U", b"P", b"F"]), ear.box.ear,
                        ear.box.its, ear.box.ours, 2 ** 31 + chance.getrandbits(20))
    packet = outpost.seal(bytes(32), b"b", head, chance.randbytes(chance.randrange(1200)))
    ear.give(udp((ROUTER_IP, 9), (EAR_IP, outpost.PORT), packet, ear.mac))


def _flooded(seconds: float, rates=(1000, 3000, 6000, 12000)) -> None:
    """Frames faster than they were recorded, and junk for its own port. What the chip can do
    here is what this Pi can emulate: a lower bound."""
    with board() as ear:
        ear.wants["most"] = 1000
        ear.talks()
        calm = ear.counts()
        end = time.monotonic() + seconds
        k = 0
        while time.monotonic() < end:
            rate = rates[k % len(rates)]
            k += 1
            ear.order(f"rate {rate}")
            ear.turn(2)
            before, n, at = ear.counts(), len(ear.waves), time.monotonic()
            for _ in range(20):
                for _ in range(5 if k % 2 else 0):
                    _junk(ear, ear.chance)
                ear.turn(.5)
            after, took = ear.counts(), time.monotonic() - at
            sent = [w for g in ear.waves[n:] for w in g.says.waves]
            if k <= 2 * len(rates) or not k % 20:
                state = ear.states()[-1]
                say(f"wanted {rate}/s: {(after[0] - before[0]) / took:.0f} frames/s played, "
                    f"{(after[1] - before[1]) / took:.0f} waves/s measured, "
                    f"{len(sent) / took:.0f} waves/s sent; free {after[5]} bytes, least "
                    f"{after[6]}, largest piece {after[7]}; lost {state.lost}")
            ear.got[:-5], ear.waves[:-1] = [], []
        assert restarts(ear) == ["power"], ear.lines[-5:]
        ear.order("rate 0")
        ear.turn(5)
        ear.waves.clear()
        ear.turn(10)
        true_waves(ear, by_air=False)
        end_ = ear.counts()
        say(f"free memory calm {calm[5]}, afterwards {end_[5]}, the least there was {end_[6]}")
        assert end_[5] > calm[5] - 4096, "memory is lost"


@scene
def floods() -> None:
    _flooded(100)


def hour() -> None:
    _flooded(3600)


def main(names: List[str]) -> int:
    chip.end_cleanly()
    if chip.ready():
        raise SystemExit(chip.ready())
    build()
    every = dict(SCENES, hour=hour)
    bad = 0
    for name in names or SCENES:
        print(name, flush=True)
        began = time.monotonic()
        try:
            every[name]()
            print(f"  good, {time.monotonic() - began:.0f} s", flush=True)
        except AssertionError as e:
            bad += 1
            import traceback
            traceback.print_exc()
            print(f"  BAD, {time.monotonic() - began:.0f} s: {e}", flush=True)
    return bad


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
