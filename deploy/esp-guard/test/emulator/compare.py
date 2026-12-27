# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The promise "nothing that works today changes", as a comparison.

The same stand-in runs twice: alone (A), and linked with the addition (B). Both get the same
bytes typed, the ``guard`` lines too: the old console must see them all, as today. Then the
whole lines of the addition are taken out of what B said, and the rest must be what A said,
byte for byte.

It does not depend on time. What a run says is taken apart into its streams (heartbeats,
detections, answers), because two tasks may take turns differently in every run; each stream
must be the same. Heartbeats, detections and the sums over the frames are also computed here
and not only taken from A, so A cannot be wrong in the same way as B.

A comparison in which the addition does nothing proves nothing: :func:`judge` also wants signs
of life (every command answered, frames seen, the kinds of line that the scene must bring).
"""
from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

import tape as air
from chip import LINE, NO_BRAKE, Chip

LONGEST = 480                              # bytes of a line of the addition, its end included
OURS = re.compile(rb'(?:^|(?<=\n))\{"t":"(?:guard_[a-z]+|wifi_roster)"[^\n]*\n')
INSIDE = re.compile(rb'"t":"(?:guard_|wifi_roster)')
GUARD = re.compile(rb"^guard(?: [^\r\n]*)?$")
OWN_WAY = b'"t":"guard_'
ALREADY = "already without the addition"
# Commands of the stand-in that take their time, and the end of their answers.
SLOW = {b"wait": b'"cmd":"wait","arg":0}', b"rest": b'"cmd":"rest","arg":0}', b"scan": b"]}]}",
        b"search": b"]}]}", b"stacks": b'"task":""', b"busy": b'"cmd":"busy"',
        b"port": b'"cmd":"port"', b"baud": b'"cmd":"baud"', b"speeds": b'"clock":'}


@dataclass(frozen=True)
class Scene:
    """What the stand-in does, what is typed, what is in the air."""
    name: str
    # Pieces, as a person or a program would send them. A number: seconds in which nothing is typed.
    typed: Sequence[Union[bytes, float]]
    how: str = ""                          # see readScene() in the stand-in
    frames: Tuple[air.Frame, ...] = ()
    brings: Tuple[str, ...] = ()           # kinds of line that the addition must say
    options: Tuple[str, ...] = ()          # of the emulator
    speed: float = LINE
    settle: float = 0.25                   # seconds after each piece
    slow: float = 1.0                      # wait so many times longer for everything
    stays_off: str = ""                    # the reason that "guard on" must be refused with
    # More is typed than the queue of a busy console holds. How much of it gets lost is a matter
    # of time, also without the addition: at least so many bytes must arrive.
    loses_input: int = 0
    silent: bool = False                   # no driver on the line: the addition cannot speak

    @property
    def text(self) -> bytes:
        return b"".join(p for p in self.typed if isinstance(p, bytes))

    def setting(self, key: str, other: str) -> str:
        found = re.search(rf"\b{key}=(\S+)", self.how)
        return found.group(1) if found else other


@dataclass
class Run:
    out: bytes
    typed: bytes
    starts: int
    changed: List[int]
    finished: bool
    unanswered: List[bytes] = field(default_factory=list)

    @property
    def body(self) -> bytes:
        """From the stand-in's first line on (before it the chip's own start text)."""
        at = self.out.find(b'{"t":"boot"')
        return self.out[at:] if at >= 0 else b""

    def last(self, kind: str) -> dict:
        found = re.findall(rb'\{"t":"' + kind.encode() + rb'"[^\n]*\}', self.out)
        try:
            return json.loads(found[-1]) if found else {}
        except ValueError:                 # something else got into this line
            return {}

    @property
    def ours(self) -> List[bytes]:
        """The lines of the addition; the first one may come before the stand-in says a word."""
        return OURS.findall(self.out)


# --------------------------------------------------------------------------- #
# one run
# --------------------------------------------------------------------------- #
def calm(scene: Scene) -> Scene:
    """The same scene by a clock that counts instructions. A busy Pi then no longer looks like a
    board that stands still for seconds, and times mean something; but it takes much longer."""
    return replace(scene, options=(*scene.options, "-icount", "shift=2"), speed=NO_BRAKE, slow=10)


def play(flash: Path, scene: Scene, joined: bool) -> Run:
    """``joined``: with the addition, so a ``guard`` line is answered before the next piece."""
    typed = b""
    unanswered = []
    patience, moment = 240.0 * scene.slow, 40.0 * scene.slow
    with Chip(flash, scene.how, air.tape(scene.frames) if scene.frames else b"",
              scene.speed, scene.options) as chip:
        chip.boot(90.0 * scene.slow)
        chip.turn(1.0)
        if joined and not scene.silent:    # it says that it is there before anybody asks
            chip.turn(moment, OWN_WAY, 0)
        for piece in scene.typed:
            if not isinstance(piece, bytes):
                chip.turn(piece * scene.slow)
                continue
            at = len(chip.out)
            typed += piece
            chip.say(piece)
            first = re.split(rb"[ \n]", piece)[0]
            if first in SLOW:
                chip.turn(patience, SLOW[first], at)
            elif joined and not scene.silent and piece.endswith(b"\n") \
                    and any(GUARD.match(line) for line in piece.splitlines()):
                if not chip.turn(moment, OWN_WAY, at):
                    unanswered.append(piece)
                    if len(unanswered) == 3:
                        moment = 1.0       # it is mute: no use to wait long for the others too
                chip.turn(0.05)
            else:
                chip.turn(scene.settle)
        for piece, seconds in ((b"quiet 1\n", 1.5), (b"end\n", 0.0)):
            typed += piece
            chip.say(piece)
            chip.turn(seconds)
        finished = chip.turn(patience, b'"write_us"', 0)
        chip.turn(0.6)
        out = chip.stop()
        out = out[:out.rfind(b"\n") + 1]      # the end came in the middle of a line
        return Run(out, typed, chip.starts, chip.changed(), finished, unanswered)


# --------------------------------------------------------------------------- #
# what the stand-in must say, computed here
# --------------------------------------------------------------------------- #
KINDS = ("DEAUTH_FLOOD_SRC", "BEACON_FLOOD", "EVIL_TWIN", "BEACON_SSID_SPAM")


def _letters(h: int, start: int, count: int) -> str:
    return "".join(chr(65 + ((h + i) & 0xFFFFFFFF) % 26) for i in range(start, start + count))


def heartbeats(count: int) -> bytes:
    return "".join(
        f'{{"t":"heartbeat","mode":"monitor","channel":6,"uptime_ms":{n * 5000 & 0xFFFFFFFF},'
        f'"frames_seen":{n * 1234},"dropped":0,"wifi_connected":false,"detections_total":{n}}}\r\n'
        for n in range(count)).encode()


def detections(count: int) -> bytes:
    out = []
    for n in range(count):
        h = n * 2654435761 & 0xFFFFFFFF
        out.append(f'{{"T":"DETECTION","Q":{n:X},"TYPE":"{KINDS[h >> 30]}","MAC":"02:00:00:00:'
                   f'{16 + (h >> 8) % 200:X}:AA","E":"{_letters(h, 0, 4 + (h >> 16) % 40)}"}}\r\n')
    return "".join(out).encode()


def capitals(count: int) -> bytes:
    """The detection task when two tasks write without a lock (scene ``whole=0``)."""
    out = []
    for n in range(count):
        h, i = n * 2654435761 & 0xFFFFFFFF, 0
        while i < 6 + (h >> 16) % 40:
            many = 1 + ((h + i) & 0xFFFFFFFF) % 7
            out.append(_letters(h, i, many))
            i += many
        out.append("\n")
    return "".join(out).encode()


def frame_sums(frames: Sequence[air.Frame], order: Sequence[int], filter_mask: int = 5) -> dict:
    """Count, bytes and check sum of the frames that the old callback must get when the frames
    ``order`` were played. Only for its usual filter (management and data)."""
    crc = count = size = 0
    ready: Dict[int, Tuple[bytes, int]] = {}
    for i in order:
        f = frames[i]
        if f.broken or not filter_mask >> f.kind & 1:
            continue
        if i not in ready:
            length = min(max(f.length, len(f.data)) + 4, 4095)
            body = f.data[:length - 4] + bytes((k * 37 + 11) & 255
                                               for k in range(len(f.data), length - 4))
            head = bytes([f.kind, f.rssi & 255, f.channel, 0, length & 255, length >> 8])
            ready[i] = (head + body, length)
        crc, count, size = zlib.crc32(ready[i][0], crc), count + 1, size + ready[i][1]
    return {"frames": count, "frames_crc": f"{crc:08x}", "bytes": size & 0xFFFFFFFF}


def played(scene: Scene) -> List[int]:
    """Which frames of the recording the typed ``play`` and ``flood`` commands brought."""
    order: List[int] = []
    for line in scene.text.replace(b"\r", b"").split(b"\n"):
        found = re.match(rb"(?:play|flood) (\d+)", line)
        if found:
            order += [i % len(scene.frames) for i in range(int(found.group(1)))]
    return order


# --------------------------------------------------------------------------- #
# taking apart
# --------------------------------------------------------------------------- #
def without_ours(body: bytes) -> bytes:
    return OURS.sub(b"", body)


def streams(body: bytes) -> Dict[str, bytes]:
    out = {"heartbeat": b"", "detection": b"", "answer": b""}
    for line in body.splitlines(keepends=True):
        if line.startswith(b'{"t":"x"') or line.startswith(b'{"t":"sums"'):
            continue
        kind = ("heartbeat" if line.startswith(b'{"t":"heartbeat"') else
                "detection" if line.startswith(b'{"T"') else "answer")
        out[kind] += line
    return out


def mixture(text: bytes, parts: Sequence[bytes]) -> int:
    """How far ``text`` is a mixture of beginnings of ``parts``, each in its own order. All of
    it: ``len(text)``."""
    states: Set[Tuple[int, ...]] = {tuple(0 for _ in parts)}
    for at, byte in enumerate(text):
        new = {st[:i] + (st[i] + 1,) + st[i + 1:] for st in states for i, p in enumerate(parts)
               if st[i] < len(p) and p[st[i]] == byte}
        if not new:
            return at
        states = new if len(new) < 4000 else set(sorted(new)[:4000])
    return len(text)


def _difference(what: str, a: bytes, b: bytes) -> str:
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return (f"{what}: differs at byte {i} of {len(a)}/{len(b)}: "
            f"{a[max(0, i - 40):i + 40]!r} / {b[max(0, i - 40):i + 40]!r}")


# --------------------------------------------------------------------------- #
# the verdicts
# --------------------------------------------------------------------------- #
def judge_old(scene: Scene, run: Run, plain: Run, sure: bytes = b"") -> List[str]:
    """Everything that is wrong with the old side of a run (also of A itself). ``sure``: the
    answers alone, from a run with whole lines (for ``whole=0``)."""
    bad: List[str] = []
    if not run.finished:
        bad.append(f"the end never came; last: {run.out[-120:]!r}")
    if run.starts != 1:
        bad.append(f"the chip started {run.starts} times")
    if run.changed:
        bad.append(f"the flash was written to at {[hex(at) for at in run.changed]}")
    rest = without_ours(run.body)
    if INSIDE.search(rest):
        at = INSIDE.search(rest).start()
        bad.append("a line of the addition lies inside a line of the old program: "
                   f"{rest[max(0, at - 60):at + 40]!r}")
    if scene.setting("whole", "1") == "0":     # two tasks without a lock
        text = rest[:rest.find(b'{"t":"sums"')]
        far = mixture(text, [sure, heartbeats(2000), capitals(4000)])
        if far != len(text):
            bad.append(f"no mixture of the known streams from byte {far} of {len(text)}: "
                       f"{text[max(0, far - 60):far + 40]!r}")
    else:
        a, b = streams(plain.body), streams(rest)
        for kind, all_of_it in (("heartbeat", heartbeats(3000)), ("detection", detections(9000))):
            if not all_of_it.startswith(b[kind]) or bool(a[kind]) != bool(b[kind]):
                bad.append(_difference(f"{kind}, not what the stand-in must say", all_of_it,
                                       b[kind]))
        if a["answer"] != b["answer"] and not scene.loses_input:
            bad.append(_difference("answers", a["answer"], b["answer"]))
    sums, before = run.last("sums"), plain.last("sums")
    if not sums or not before:
        return bad + ["no sums"]
    if scene.loses_input:
        if sums["rx"] < scene.loses_input:
            bad.append(f"the old console got only {sums['rx']} bytes of {len(run.typed)}")
    # (Without a driver the system itself changes the ends of lines: compared with A only.)
    elif not scene.silent and (sums["rx"], int(sums["rx_crc"], 16)) \
            != (len(run.typed), zlib.crc32(run.typed)):
        bad.append(f"the old console got other bytes: {sums['rx']} instead of {len(run.typed)}")
    for key in ("rx", "rx_crc", "frames", "frames_crc", "bytes", "frames2", "frames2_crc",
                "played"):
        if sums[key] != before[key] and not (scene.loses_input and key.startswith("rx")):
            bad.append(f"{key}: {sums[key]} instead of {before[key]}")
    if scene.frames and b"wifi " not in scene.text and scene.setting("nocb", "0") == "0":
        for key, value in frame_sums(scene.frames, played(scene)).items():
            if sums[key] != value:
                bad.append(f"{key} of the old callback: {sums[key]}, computed {value}")
    if sums["wrong_writes"]:
        bad.append(f"{sums['wrong_writes']} writes gave back a wrong number")
    if not sums["heap_ok"]:
        bad.append("the heap is damaged")
    # 1,708 of the fixed part; refused three times as often it is the same.
    if scene.stays_off and plain.last("x")["free"] - run.last("x")["free"] > 1900:
        bad.append("it stayed off, but keeps memory all the same: "
                   f"{run.last('x')['free']} bytes free instead of {plain.last('x')['free']}")
    return bad


def judge_ours(scene: Scene, run: Run) -> List[str]:
    """Everything that is wrong with the lines of the addition, and with its silence."""
    bad: List[str] = []
    if scene.silent:
        return ["it speaks without a driver on the line"] if run.ours else []
    lines: List[dict] = []
    for raw in run.ours:
        if len(raw) > LONGEST:
            bad.append(f"a line of {len(raw)} bytes: {raw[:60]!r}")
        try:
            lines.append(json.loads(raw))
        except ValueError:
            bad.append(f"a line of the addition is no JSON: {raw[:120]!r}")
    status = [line for line in lines if line["t"] == "guard_status"]
    if not status:
        return bad + ["the addition says nothing"]
    seen = [s["seen"] for s in status]
    if seen != sorted(seen):
        bad.append(f"the number of frames it has seen goes down: {seen}")
    if run.unanswered:
        bad.append(f"not answered: {run.unanswered[:4]} ({len(run.unanswered)} in all)")
    asked = b"guard on\n" in scene.text
    if scene.stays_off:
        if any(s["on"] for s in status):
            bad.append("it says that it is on, although it must refuse")
        if not any(s.get("why") == scene.stays_off for s in status):
            bad.append(f"it does not say why it stays off ({scene.stays_off})")
    elif asked:
        if not any(s["on"] for s in status):
            bad.append(f"it never went on: {status[-1]}")
        if scene.frames and not max(s["seen"] for s in status):
            bad.append("it never saw a frame: its place at the callback is not alive")
    if status[0]["on"]:
        bad.append("it was on before anybody asked for it")
    # The temperature that the old program can read as well.
    heats = {53, *map(int, re.findall(rb"^heat (\d+)$", scene.text, re.M))}
    said = {line["temp"] for line in lines if "temp" in line}
    if said - heats or (b"heat " in scene.text and said != heats):
        bad.append(f"it says {sorted(said)} degrees, it was {sorted(heats)}")
    if any(s.get("slow", 0) > s.get("looked", 0) for s in status):
        bad.append("more slow frames than frames")
    if b"guard waves on" in scene.text:
        bad += judge_waves(lines, any(f.by for f in scene.frames), scene.slow > 1,
                           b"rest 21000" in scene.text)
    missing = set(scene.brings) - {line["t"] for line in lines}
    if missing:
        bad.append(f"no line of the kind {sorted(missing)}")
    if b"speeds\n" in scene.text:
        bad += judge_speed([line["baud"] for line in lines if line["t"] == "guard_line"], run)
    return bad


def judge_waves(lines: List[dict], known: bool, steady: bool, left: bool) -> List[str]:
    """The lines about everybody's waves. ``known``: the recording says who really sent each one.
    ``steady``: the clock counts instructions (:func:`calm`). By the other one a very busy Pi makes
    the board so slow that it has no time for the raw waves, which come last of all: then nothing is
    said about their number."""
    if not known:
        return []
    bad = air.misnamed(lines)[:5]
    speed = USUAL
    for line in lines:
        speed = line.get("baud", speed)
        if line["t"] == "guard_raw" and speed == USUAL:
            return bad + ["a raw wave was told on the usual line"]
    how = [line["how"] for line in lines if "how" in line]
    if not how or max(h[4] for h in how) < 50:
        bad.append(f"hardly any receipt was known by the frame before it: {how}")
    raw = sum(len(line["w"]) for line in lines if line["t"] == "guard_raw")
    if steady and raw < 200:
        bad.append("hardly any raw wave was told")
    if steady and not any(row[2] == "n" for line in lines if line["t"] == "guard_raw"
                          for row in line["w"]):
        bad.append("no receipt without a name was told")
    status = [line for line in lines if line["t"] == "guard_status"]
    if not any(s["waves"] for s in status) or status[-1]["waves"]:
        bad.append("it does not say when it measures everybody's waves")
    ended = sum(a["waves"] and b["on"] and not b["waves"] for a, b in zip(status, status[1:]))
    if ended < 1 + left:                   # once with "off", once because nobody asks any more
        bad.append("the waves do not end by themselves")
    free = [s["free"] for s in status if s["on"] and not s["waves"]]
    if free and max(free) - free[-1] > 20000:                 # it takes 42 KB while it measures
        bad.append(f"the memory for the waves did not come back: {free}")
    return bad


USUAL, SILENT_MS = 115200, 22              # it is silent for 25, seen once a millisecond


def judge_speed(said: List[int], run: Run) -> List[str]:
    """The changes of the line's speed, as the stand-in has seen them from outside. The emulator
    forgets which clock the line uses (the driver writes 3 for 40 MHz and reads 1 for 80), so the
    driver reckons with the wrong one: fast is 230,400 there. The usual speed must be what it was,
    bit for bit."""
    told = [json.loads(text) for text in
            re.findall(rb'\{"t":"x","speeds":(\[[^\n]*\]),"clock":1\}', run.out)]
    if len(told) != 6:
        return [f"the speeds were told {len(told)} times, not six times"]
    seen = told[-1]
    is_fast = lambda baud: abs(baud - 2 * USUAL) < USUAL / 50            # noqa: E731
    usual = max((c[1] for c in seen if abs(c[1] - USUAL) < USUAL / 50), default=0)
    ours = [c for c in seen if not c[4]]
    bad: List[str] = []
    if sum(is_fast(c[1]) for c in ours) < 6:
        bad.append(f"the line became fast only {sum(is_fast(c[1]) for c in ours)} times")
    if not all(is_fast(c[1]) or c[1] == usual for c in ours):
        bad.append(f"another speed than the two: {[c[1] for c in ours]}")
    if left := [c[2] for c in ours if c[2]]:
        bad.append(f"the speed changed while bytes were still under way: {left}")
    if short := [c[3] for c in ours if 0 < c[3] < SILENT_MS]:
        bad.append(f"after a change somebody spoke already after {short} ms")
    # Those that ended by themselves: nobody was heard at the new speed (three times), nobody asked again.
    *unheard, unasked = (after[len(before):] for before, after in zip(told, told[1:5]))
    for there, about, until in (*((t, 1500, 7000) for t in unheard), (unasked, 10000, 15000)):
        if there == [] and about == 1500 and any(unheard):
            continue                               # "not now", but another time it was
        if len(there) != 2 or not about - 100 <= there[1][0] - there[0][0] < until:
            bad.append(f"it did not go back by itself after {about} ms: {there}")
    if seen[-1][1] != usual or said[-1:] != [USUAL]:
        bad.append(f"in the end the line is not as fast as before: {seen[-1:]}, {said[-3:]}")
    return bad


@dataclass
class Verdict:
    scene: str
    bad: List[str]
    plain: Optional[Run] = None
    joined: Optional[Run] = None


def compare(plain: Path, joined: Path, scene: Scene, a: Optional[Run] = None,
            sure: bytes = b"") -> Verdict:
    """Run the scene with and without the addition. ``a``: the run without it, if there is one
    already."""
    if scene.setting("whole", "1") == "0" and not sure:
        clean = replace(scene, how=scene.how.replace("whole=0", "whole=1"))
        sure = streams(play(plain, clean, False).body)["answer"]
    if a is None:
        a = play(plain, scene, False)
    bad = [f"{ALREADY}: {b}" for b in judge_old(scene, a, a, sure)]
    b = play(joined, scene, True)
    return Verdict(scene.name, bad + judge_old(scene, b, a, sure) + judge_ours(scene, b), a, b)
