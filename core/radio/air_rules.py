# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What probably sends there: fixed rules for the one-bit sweeps of the two nRF24 radios.

A look is one radio on one 1 MHz channel: "stronger than about -64 dBm at the end of 220 us",
yes or no. ``scan 10`` gives 20 looks for each channel in about half a second, and only their
sum. No strength, no time, no content. So everything here is about shares ("in 3 of 20 looks")
over 10 to 20 rows, and about four things that a sum still shows: where, how wide, which shape,
and how evenly it comes from row to row.

The last one is the best sign of a microwave oven. Its tube follows the mains: on for a bit less
than half of every 20 ms. Ten passes meet ten different moments of that beat, so the count is
nearly the same in every row, much steadier than chance allows. Traffic of any kind scatters at
least like chance.

None of this has been held against a real, known sender yet: the numbers come from invented air
and from eight saved sweeps.

Frequencies are channel numbers of the nRF24: n = 2400 + n MHz. Pure functions, no clock, no
file, no numpy: the live part, the scan module and the training script all use the same ones.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from operator import mul
from typing import Any, Callable, List, Optional, Sequence, Set, Tuple

RULES = 2                           # grows when a rule changes: a trained model fits one version
CHANNELS = 84                       # 2400 to 2483 MHz
ANNOUNCE = (2, 26, 80)              # Bluetooth LE devices announce themselves there
NEAR_ANNOUNCE = frozenset(c + d for c in ANNOUNCE for d in range(-2, 3))
PASSES = 10                         # of one row; not 50 or 20 (a scan's own) or 1 (a person's)
CHANNEL_MS = 0.594                  # one channel, both radios: 80 take 47.5 ms (seen 25 Dec 2026)
MIN_ROWS, MAX_ROWS = 10, 20         # judge from here on; older rows fall out
GONE = 6                            # a patch that was not there in the last 6 rows gets no name
DEAFER = .05                        # one radio hears less than this part of the other: not believed
OWN_MUCH = .05                      # air time of this box from which on a lit band is its own
SURE, LIKELY, MAYBE = 3, 2, 1

Counts = Sequence[Optional[int]]


@dataclass
class Row:
    """One sweep: hits of radio 1 and 2 for 84 channels, None where it did not listen."""
    n: int                          # passes
    channels: int                   # channels of one pass, also those above 2483 MHz
    a: Counts
    b: Counts
    own: Optional[float] = None     # share of its time in which this box was sending itself
    split: bool = False             # added up from single sweeps (core.radio.singles): the beat of
    #                                 the mains does not show, however evenly a tube burns


def centre(wifi: int) -> int:
    """Middle of a 2.4 GHz Wi-Fi channel as a channel number of the nRF24."""
    return 7 + 5 * wifi


def own_share(frames: int, octets: int, seconds: float) -> float:
    """Air time of the box's own Wi-Fi from its counters (tx_packets, tx_bytes): 45 us for each
    frame and the data at 72 Mbit/s. An estimate; it matters whether it is 0.1, 1 or 20 %."""
    return min(1.0, (frames * 45e-6 + octets * 8 / 72e6) / seconds) if seconds > 0 else 0.0


# --------------------------------------------------------------------------- a row from a frame
_FIRST = {"r": 1, "f": 1, "i": 1}   # modes that sweep one unbroken row, and its first channel


def _whole(value: Any, low: int, high: int) -> Optional[int]:
    return value if type(value) is int and low <= value <= high else None


def read_row(frame: Any, asked: Optional[int] = None, own: Optional[float] = None) -> Optional[Row]:
    """A ``scan_result`` as a row. None when it cannot be used: damaged, somebody else's (another
    number of passes than ``asked``), too few channels, looks too short to be valid, or no
    working radio."""
    if not isinstance(frame, dict) or frame.get("ok") is False:
        return None
    n, total = _whole(frame.get("passes"), 1, 200), _whole(frame.get("channels_total"), 70, 126)
    first = _FIRST.get(str(frame.get("mode") or "").strip().lower())
    dwell, modules = frame.get("dwell_us"), frame.get("modules")
    if None in (n, total, first) or asked not in (None, n) or not isinstance(modules, list):
        return None
    if type(dwell) is int and dwell < 170:      # the detector needs 130 + 40 us (data sheet, 6.4)
        return None
    sides: List[Counts] = []
    for m in modules[:2]:
        if not isinstance(m, dict) or m.get("ok") is False or not isinstance(m.get("hits"), list):
            continue
        line: List[Optional[int]] = [0 if first <= c < first + total else None
                                     for c in range(CHANNELS)]
        for h in m["hits"][:126]:
            c = _whole(h.get("ch"), 0, CHANNELS - 1) if isinstance(h, dict) else None
            k = _whole(h.get("hits"), 0, 10 ** 6) if c is not None else None
            if k is not None and line[c] is not None:
                line[c] = max(line[c], min(k, n))
        sides.append(line)
    if not sides:
        return None
    return Row(n, total, sides[0], sides[1] if len(sides) > 1 else [None] * CHANNELS, own,
               "merged" in frame)


def unusable(frame: Any, asked: int) -> str:
    """Why :func:`read_row` refuses this frame, so that people can be told what to do: 'few' the
    board is set to a few channels · 'silent' no radio answers · 'other' it is the answer to
    somebody else's question · 'broken'. '' for a sound one."""
    if read_row(frame, asked) is not None:
        return ""
    if not isinstance(frame, dict) or frame.get("ok") is False:
        return "broken"
    n, total = _whole(frame.get("passes"), 1, 200), _whole(frame.get("channels_total"), 1, 126)
    mode, modules = frame.get("mode"), frame.get("modules")
    if None in (n, total) or not isinstance(mode, str) or not isinstance(modules, list):
        return "broken"
    if n != asked:
        return "other"
    if total < 70 or mode.strip().lower() not in _FIRST:
        return "few"
    sides = [m for m in modules[:2] if isinstance(m, dict)]
    return "silent" if sides and all(m.get("ok") is False for m in sides) else "broken"


def shares(row: Row) -> List[Optional[int]]:
    """The row for the picture: 0..100, hits of both radios / looks of both. None = not listened."""
    out: List[Optional[int]] = []
    for pair in zip(row.a, row.b):
        there = [v for v in pair if v is not None]
        out.append(round(100 * sum(there) / (row.n * len(there))) if there else None)
    return out


def radios(rows: Sequence[Row]) -> str:
    """'' both fine · 'one' only one answers · 'disagree' one hears far more · 'deaf' not one hit
    although this box, centimetres away, was sending itself."""
    if any(all(v is None for v in side) for r in rows for side in (r.a, r.b)):
        return "one"
    a, b = (sum(v or 0 for side in sides for v in side)
            for sides in ([r.a for r in rows], [r.b for r in rows]))
    # its own frames fill the 17 channels of its Wi-Fi: so many hits there must have been
    if a + b == 0 and sum((r.own or 0.0) * r.n * 2 * 17 for r in rows) >= 30:
        return "deaf"
    looks = sum(r.n * sum(v is not None for v in r.a) for r in rows)
    stuck = max(a, b) >= .9 * looks and min(a, b) < .6 * looks      # a data line that says 1
    return "disagree" if stuck or a + b >= 200 and min(a, b) < DEAFER * max(a, b) \
        or not min(a, b) and max(a, b) >= 60 else ""


def signals(rows: Sequence[Row], usual: float = .0008) -> bool:
    """Was anything strong heard at all, with a name or without one? ``usual`` as in
    :func:`judge`."""
    heard = [v for r in rows for side in (r.a, r.b) for v in side if v is not None]
    looks = sum(r.n * sum(v is not None for side in (r.a, r.b) for v in side) for r in rows)
    return sum(heard) > 0 and sum(heard) >= usual * looks


def beat_shows(n: int, channels: int, mains: float = 50.0) -> bool:
    """Do the passes of one row meet the mains at different moments? In "full spectrum" (100
    channels) a pass lasts 59.4 ms, almost exactly three periods: a row then sees one moment
    only, the beat is lost."""
    period = 1000 / mains
    step = (CHANNEL_MS * channels) % period
    return n * min(step, period - step) >= period


# --------------------------------------------------------------------------- rows added up
def mean(values: Sequence[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def quantile(values: Sequence[float], q: float) -> float:
    v = sorted(values)
    return v[min(len(v) - 1, int(q * (len(v) - 1) + .5))] if v else 0.0


@dataclass
class Window:
    rows: Sequence[Row]
    heard: List[int]                    # channels that were listened to
    hits: List[int]                     # per channel, both radios, all rows
    looks: List[int]
    share: List[float]
    scatter: List[Optional[float]]      # variance from row to row / that of pure chance
    own: float
    cells: List[List[List[int]]] = field(repr=False)        # [row][radio][channel]


def add_up(rows: Sequence[Row]) -> Optional[Window]:
    """Rows of the same channels. None without any."""
    if not rows:
        return None
    heard = [c for c in range(CHANNELS)
             if all(r.a[c] is not None or r.b[c] is not None for r in rows)]
    cells = [[[v or 0 for v in side] for side in (r.a, r.b)] for r in rows]
    hits, looks = [0] * CHANNELS, [0] * CHANNELS
    spread: List[List[float]] = [[] for _ in range(CHANNELS)]
    n = rows[-1].n
    alike = [i for i, r in enumerate(rows) if r.n == n]         # scatter needs rows of equal length
    for side in (0, 1):
        listened = sum(r.n for r in rows if any(v is not None for v in (r.a, r.b)[side]))
        columns = list(zip(*(cell[side] for cell in cells)))
        same = columns if len(alike) == len(rows) else list(zip(*(cells[i][side] for i in alike)))
        m = len(alike)
        for c in heard:
            hits[c] += sum(columns[c])
            looks[c] += listened
            k = sum(same[c]); p = k / (m * n)
            if m >= 6 and .12 < p < .88:                        # else chance alone is too coarse
                variance = (sum(map(mul, same[c], same[c])) - k * k / m) / (m - 1)
                spread[c].append(variance / (n * p * (1 - p)))
    return Window(rows, heard, hits, looks, [h / k if k else 0.0 for h, k in zip(hits, looks)],
                  [mean(s) if s else None for s in spread],
                  mean([r.own for r in rows if r.own is not None]), cells)


def smooth(w: Window) -> List[Optional[float]]:
    """Share over five neighbouring channels; None where nobody listened."""
    out: List[Optional[float]] = [None] * CHANNELS
    for c in w.heard:
        lo, hi = max(0, c - 2), c + 3
        out[c] = sum(w.hits[lo:hi]) / sum(w.looks[lo:hi])
    return out


def part(w: Window, lo: int, hi: int, shut: Set[int] = frozenset()) -> Tuple[int, int]:
    """(hits, looks) of the channels lo..hi, without the ``shut`` ones."""
    cs = [c for c in range(max(0, lo), min(CHANNELS - 1, hi) + 1) if w.looks[c] and c not in shut]
    return sum(w.hits[c] for c in cs), sum(w.looks[c] for c in cs)


def everything(w: Window) -> bool:
    """Energy on every channel at once: four or more channels busy at the same moment, the middle
    one in 3 % of the looks, the quietest tenth not far behind. No normal traffic looks so, but
    this box itself does when it sends much, and a jumping sender that is very near or very
    busy: so it says what it sees, not what it is."""
    s = [w.share[c] for c in w.heard]
    middle = quantile(s, .5)
    return sum(s) >= 4 and middle >= .03 and quantile(s, .1) >= .3 * middle


def was_everything(rows: Sequence[Row]) -> bool:
    """Has energy on every channel come to its end? Two such rows among twenty still light the
    whole window, so the picture would long be dark beside "The band is full"."""
    w, now = add_up(rows[-MAX_ROWS:]), add_up(rows[-GONE:])
    if w is None or not everything(w):
        return False
    before, after = (quantile([x.share[c] for c in w.heard], .5) for x in (w, now))
    return 2 * after < before


# --------------------------------------------------------------------------- wide patches
@dataclass
class Block:
    lo: int                             # first and last channel at half height
    hi: int
    top: float                          # share in its upper half
    peak: float                         # its busiest channel
    around: float                       # share 4 to 9 MHz beside it
    louder: float                       # the same, on its louder side
    flat: float                         # width near the top / near the foot: 1 a table, 0.3 a bell
    core: int                           # channels with at least half of the peak
    beat: Optional[float]               # scatter of its calmest channels: 1 is chance, 0.5 a beat
    awake: float                        # share of the rows in which it was there
    foot: Tuple[int, int]               # with its slopes
    idle: int = 0                       # rows since it was last there
    wifi: int = 0                       # the Wi-Fi channel that fits best, 0 none
    off: float = 9.0                    # MHz between its middle and that channel's

    @property
    def width(self) -> int:
        return self.hi - self.lo + 1

    @property
    def middle(self) -> float:
        return (self.lo + self.hi) / 2


def _reach(s: Sequence[Optional[float]], start: int, level: float,
           taken: Set[int]) -> Tuple[int, int]:
    """Outwards from ``start`` while the share stays above ``level``; holes of two channels are
    crossed (walls swallow single frequencies)."""
    ends = []
    for step in (-1, 1):
        c, end, miss = start + step, start, 0
        while 0 <= c < CHANNELS and s[c] is not None and c not in taken and miss <= 2:
            end, miss = (c, 0) if s[c] >= level else (end, miss + 1)
            c += step
        ends.append(end)
    return ends[0], ends[1]


def _foot(s: Sequence[Optional[float]], lo: int, hi: int, floor: float,
          peak: float) -> Tuple[int, int]:
    """The block with its slopes: outwards until it has come down, or something else begins to
    rise."""
    ends = []
    for edge, step in ((lo, -1), (hi, 1)):
        c, low = edge, s[edge]
        while 0 <= c + step < CHANNELS and s[c + step] is not None:
            v = s[c + step]
            if v <= floor + .08 * (peak - floor) or v > low * 1.33 + .01:
                break
            low, c = min(low, v), c + step
        ends.append(c)
    return ends[0] - 2, ends[1] + 2


def _calmest(w: Window, lo: int, hi: int) -> Optional[float]:
    """Mean scatter of its calmest neighbours (7 channels, 5 of a small block). None: cannot be
    judged."""
    span, best = 7 if hi - lo >= 8 else 5, None
    for c in range(lo, hi - span + 2):
        v = [x for x in w.scatter[c:c + span] if x is not None]
        if len(v) >= span - 1:
            best = mean(v) if best is None else min(best, mean(v))
    return best


def _awake(w: Window, lo: int, hi: int) -> List[int]:
    """The rows in which it was there: an oven on half power is off for seconds, a film comes in
    bursts."""
    k = [sum(row[0][lo:hi + 1]) + sum(row[1][lo:hi + 1]) for row in w.cells]
    limit = .55 * quantile(k, .85)
    return [i for i, v in enumerate(k) if v >= limit]


def find_blocks(w: Window, s: List[Optional[float]], floor: float) -> List[Block]:
    """Up to five patches, the highest first, each measured only in the rows in which it was
    there."""
    out: List[Block] = []
    taken: Set[int] = set()
    shows = beat_shows(w.rows[-1].n, w.rows[-1].channels) and not any(r.split for r in w.rows)
    for _ in range(5):
        free = [c for c in w.heard if c not in taken]
        if not free:
            break
        top = max(free, key=lambda c: s[c])
        # one burst lights several looks, hence more than the spread of single ones
        chance = 1.7 * math.sqrt(max(s[top], .002) / (3 * w.looks[top]))
        if s[top] - floor < max(.012, 4 * chance):
            break
        lo, hi = _reach(s, top, floor + .5 * (s[top] - floor), taken)
        foot, rows = _foot(s, lo, hi, floor, s[top]), _awake(w, lo, hi)
        x, t, base = w, s, floor
        if 7 <= len(rows) < .9 * len(w.rows):
            x = add_up([w.rows[i] for i in rows])
            t = smooth(x)
            base = quantile([t[c] for c in x.heard], .25)
        start = max(range(lo, hi + 1), key=lambda c: t[c] or 0.0)
        half, low, high = (_reach(t, start, base + f * (t[start] - base), taken)
                           for f in (.5, .3, .75))
        left, right = ([t[c] for c in side if 0 <= c < CHANNELS and t[c] is not None]
                       for side in (range(half[0] - 9, half[0] - 3),
                                    range(half[1] + 4, half[1] + 10)))
        upper = sorted((t[c] for c in range(half[0], half[1] + 1) if t[c] is not None),
                       reverse=True)
        peak = max(x.share[half[0]:half[1] + 1])
        b = Block(half[0], half[1], mean(upper[:max(1, len(upper) // 2)]), peak,
                  mean(left + right) if left + right else base, max(mean(left), mean(right)),
                  (high[1] - high[0] + 1) / (low[1] - low[0] + 1),
                  sum(1 for v in x.share[max(0, half[0] - 2):half[1] + 3] if v >= .5 * peak),
                  _calmest(x, *half) if shows else None, len(rows) / len(w.rows), foot,
                  len(w.rows) - 1 - rows[-1])
        if b.width >= 11:
            b.wifi = min(range(1, 14), key=lambda ch: abs(b.middle - centre(ch)))
            b.off = abs(b.middle - centre(b.wifi))
        if b.top >= 1.25 * b.around + .004:             # a shoulder of its neighbour is no block
            out.append(b)
        taken.update(range(foot[0], foot[1] + 1))
    return out


# --------------------------------------------------------------------------- the rest of the band
@dataclass
class Stray:
    free: int                           # channels that count
    hits: int = 0
    share: float = 0.0                  # hits per look
    even: float = 0.0                   # sixths of the free band with at least half of their due
    run: float = 0.0                    # neighbouring channels hit together, on average
    steady: float = 0.0                 # share of the rows with at least one hit
    lumps: float = 0.0                  # variance / mean of the hits per row: 1 is chance


def stray_hits(w: Window, shut: Set[int]) -> Stray:
    free = [c for c in w.heard if c not in shut]
    hits, looks = sum(w.hits[c] for c in free), sum(w.looks[c] for c in free)
    if len(free) < 12 or not hits:
        return Stray(len(free))
    share, sixth = hits / looks, len(free) / 6
    parts = [free[int(i * sixth):int((i + 1) * sixth)] for i in range(6)]
    even = [float(sum(w.hits[c] for c in p) >= .5 * share * sum(w.looks[c] for c in p))
            for p in parts]
    lit, runs, per_row = 0, 0, []
    for row in w.cells:
        got = 0
        for line in row:
            before = -9
            for c in free:
                if line[c]:
                    got += line[c]
                    lit += 1
                    runs += c != before + 1
                    before = c
        per_row.append(got)
    m = mean(per_row)
    lumps = sum((x - m) ** 2 for x in per_row) / max(1, len(per_row) - 1) / m
    return Stray(len(free), hits, share, mean(even), lit / runs,
                 mean([float(x > 0) for x in per_row]), lumps)


def announcing(w: Window, blocks: Sequence[Block], rest: float) -> int:
    """How many of the three announcing channels stand out from the stray hits around them."""
    count = 0
    for c in ANNOUNCE:
        if any(b.foot[0] <= c <= b.foot[1] and b.width > 7 for b in blocks):
            continue
        k, n = part(w, c - 1, c + 1)
        k0, n0 = (sum(x) for x in zip(part(w, c - 7, c - 4), part(w, c + 4, c + 7)))
        q = max(rest, .0004, min(k0 / n0, 2 * rest + .002) if n0 else 0.0)
        count += bool(n and k >= 4 and k > q * n + 3 * math.sqrt(q * n) + 1 and k / n >= 2 * q)
    return count


# --------------------------------------------------------------------------- names
@dataclass(frozen=True)
class Label:
    kind: str                           # wifi beacons hopping oven steady everything unknown
    sure: int                           # SURE LIKELY MAYBE
    lo: int                             # where, channel numbers of the nRF24
    hi: int
    wifi: int = 0                       # the Wi-Fi channel of kind "wifi"
    signs: Tuple[str, ...] = ()


@dataclass
class Judgement:
    labels: List[Label]
    blocks: List[Block]
    stray: Stray
    floor: float                        # share of the quieter quarter of the band
    own: float                          # air time of this box itself


def name_block(b: Block, known: Sequence[int], rows: int) -> Label:
    def say(kind: str, sure: int, *signs: str, wifi: int = 0) -> Label:
        return Label(kind, sure, b.lo, b.hi, wifi, signs)
    if b.peak >= .985:                              # Wi-Fi must leave gaps: 96 % at the very most
        return say("steady", LIKELY, "never pauses")
    if b.core <= 4 and b.width <= 7:
        if b.peak < .2 and any(b.lo - 1 <= c <= b.hi + 1 for c in ANNOUNCE):
            return say("beacons", MAYBE, "announcing channel")
        clear = b.peak >= .03 and b.louder <= .3 * b.peak
        return say("unknown", MAYBE, *(["narrow"] if clear else []))
    beat, bell = b.beat is not None and b.beat <= .60, b.flat <= .56
    table = b.flat >= .66 and b.off <= 1.6 and b.width <= 25
    if table and b.width >= 15 and b.wifi in known:
        beat = False                                # the pictures of a video come evenly as well
    if (38 <= b.middle <= 70 and .10 <= b.top <= .56 and b.peak <= .62 and b.around <= .5 * b.top
            and (beat or not table)):
        if beat:
            return say("oven", LIKELY if bell and rows >= 15 else MAYBE, "beat",
                       *(["bell"] if bell else []))
        if bell and b.top >= .15 and b.beat is not None and b.beat < .75:
            return say("oven", MAYBE, "bell")
    if beat and b.beat <= .45:
        return say("unknown", MAYBE, "beat")
    if b.wifi and (b.off <= 2.1 or b.width > 25):
        fits = [c for c in known if abs(centre(c) - b.middle) <= 2
                or (b.lo - 3 <= centre(c) - 8 and centre(c) + 8 <= b.hi + 3)]
        shape = b.flat >= .6 or b.top < .12
        if fits:
            near = min(fits, key=lambda c: abs(centre(c) - b.middle))
            return say("wifi", SURE if shape and rows >= 15 else LIKELY, "shape", "read there",
                       wifi=near)
        if shape and b.off <= 1.6 and b.width <= 25:
            return say("wifi", MAYBE if known else LIKELY, "shape", wifi=b.wifi)
    inside = [c for c in known if centre(c) - 10 <= b.lo and b.hi <= centre(c) + 10]
    if b.width >= 7 and inside:                     # walls have swallowed a part of the channel
        return say("wifi", LIKELY, "part", "read there",
                   wifi=min(inside, key=lambda c: abs(centre(c) - b.middle)))
    return say("unknown", MAYBE)


def whispers(w: Window, blocks: Sequence[Block], known: Sequence[int],
             floor: float) -> List[Label]:
    """Known access points whose beacons fill only 1 to 5 % of the time: the middle 15 channels
    against both sides, all looks together. One beacon lights several looks, hence three times
    the variance of chance."""
    shut = {x for b in blocks for x in range(b.foot[0], b.foot[1] + 1)} | NEAR_ANNOUNCE
    out: List[Label] = []
    left = set(known)
    while left:
        best = None
        for ch in left:
            c = centre(ch)
            core = [x for x in range(c - 7, min(CHANNELS, c + 8)) if x not in shut and w.looks[x]]
            if len(core) < 8:
                continue
            k, n = sum(w.hits[x] for x in core), sum(w.looks[x] for x in core)
            sides = [part(w, lo, hi, shut) for lo, hi in ((c - 17, c - 12), (c + 12, c + 17))]
            q = max(mean([a / b for a, b in sides if b >= 3 * w.looks[core[0]]]), floor, .0004)
            z = (k - q * n) / math.sqrt(3 * max(k, 1))
            rows = mean([float(any(line[x] for line in row for x in core)) for row in w.cells])
            if (z >= 2.6 and k / n >= max(.003, 1.6 * q) and rows >= .3
                    and (best is None or z > best[0])):
                best = (z, ch)
        if best is None:
            break
        c = centre(best[1])
        out.append(Label("wifi", LIKELY, max(0, c - 8), min(CHANNELS - 1, c + 8), best[1],
                         ("weak", "read there")))
        shut |= set(range(c - 11, c + 12))
        left = {ch for ch in left if abs(ch - best[1]) > 2}
    return out


def patches(rows: Sequence[Row]) -> List[Block]:
    """What stands out in these rows now, without names. Nothing when the whole band is lit, or
    when the beat of the mains could not show in whole sweeps either."""
    w = add_up(rows)
    if w is None or len(w.heard) < 70 or not beat_shows(PASSES, rows[-1].channels) \
            or everything(w):
        return []
    s = smooth(w)
    return [b for b in find_blocks(w, s, quantile([s[c] for c in w.heard], .25)) if b.idle < GONE]


# what is known otherwise about the beat of a patch: (patch, known channels, number of rows)
Beat = Callable[[Block, Sequence[int], int], Optional[float]]


def judge(rows: Sequence[Row], known: Sequence[int] = (), usual: float = .0008,
          beat: Optional[Beat] = None) -> Optional[Judgement]:
    """Names for a window of rows. ``known``: Wi-Fi channels on which another ear has really read
    an access point lately. ``usual``: stray hits per look that are normal at this place.
    ``beat``: asked for every patch when it does not show in these rows because they are split."""
    w = add_up(rows)
    if w is None or len(w.heard) < 70:
        return None
    s = smooth(w)
    floor = quantile([s[c] for c in w.heard], .25)
    full = everything(w)
    blocks = find_blocks(w, s, floor)
    if full:                                                # then only what rises clearly above it
        blocks = [b for b in blocks if b.top >= max(3 * floor, floor + .15)]
    elif beat and any(r.split for r in rows) and beat_shows(rows[-1].n, rows[-1].channels):
        for b in blocks:
            b.beat = beat(b, known, len(rows)) if b.idle < GONE else None
    labels = [name_block(b, known, len(rows)) for b in blocks]
    now = [i for i, b in enumerate(blocks) if b.idle < GONE]
    labels, blocks_now = [labels[i] for i in now], [blocks[i] for i in now]
    # what is left beside a stronger known patch is its other half or its slope, no other sender
    labels = [x for x, b in zip(labels, blocks_now) if x.kind != "unknown" or not any(
        y.kind in ("wifi", "oven") and o.top > b.top and abs(o.middle - b.middle) <= 35
        for y, o in zip(labels, blocks_now))]
    weak = [] if full else whispers(w, blocks, known, floor)
    labels += [x for x in weak if not any(y.kind == "wifi" and y.wifi == x.wifi for y in labels)]
    shut = set(NEAR_ANNOUNCE)
    for lo, hi in [(min(b.lo - 4, b.foot[0]), max(b.hi + 4, b.foot[1])) for b in blocks] + \
                  [(x.lo - 4, x.hi + 4) for x in weak]:
        shut.update(range(lo, hi + 1))
    rest = stray_hits(w, shut)
    oven = any(x.kind == "oven" for x in labels)
    if full:
        labels = [x for x in labels if x.kind != "unknown"] or [
            Label("everything", LIKELY, 0, CHANNELS - 1)]
    else:
        # the last ten rows are enough for a near sender, a farther one needs all of them; the
        # surer one counts
        short = _hopping(add_up(rows[-10:]), shut, usual, oven) if len(rows) >= 15 else []
        labels += max(_hopping(w, shut, usual, oven), short, key=lambda x: x[0].sure if x else 0)
        count = announcing(w, blocks, rest.share)
        if count or any(x.kind == "beacons" for x in labels):
            labels = [x for x in labels if x.kind != "beacons"]
            labels.append(Label("beacons", LIKELY if count >= 2 else MAYBE, 2, 80,
                                signs=("2402", "2426", "2480")))
    return Judgement(labels, blocks, rest, floor, w.own)


def verdict(rows: Sequence[Row], known: Sequence[int] = (), usual: float = .0008,
            beat: Optional[Beat] = None) -> Tuple[str, List[Label]]:
    """What may be said about these rows: (reason, labels). The reason is '' when the labels speak
    for themselves, 'one' when they rest on one radio only; with any other there are no labels:
    'few' too few rows or channels · 'disagree', 'deaf' the radios are not to be believed ·
    'own' the whole band is lit and this box is sending much itself · 'full' the whole band is
    lit, nobody can say why."""
    if len(rows) < MIN_ROWS:
        return "few", []
    state = radios(rows)
    if state in ("disagree", "deaf"):
        return state, []
    j = judge(rows[-MAX_ROWS:], known, usual, beat)
    if j is None:
        return "few", []
    if any(x.kind == "everything" for x in j.labels):
        return ("own" if j.own >= OWN_MUCH else "full"), []
    return state, j.labels


def _hopping(w: Window, shut: Set[int], usual: float, oven: bool) -> List[Label]:
    """Short hits everywhere, in every row, and no more lumpy than their own length: something
    that jumps.
    Every frame of this box lights the whole band, so its own share is taken off first."""
    rest, own = stray_hits(w, shut), w.own
    quiet = [r for r in w.rows if r.own is None or r.own <= .004]
    if own > .004 and len(quiet) >= 8:              # better: judge the rows in which it was silent
        rest, own = stray_hits(add_up(quiet), shut), mean([r.own or 0.0 for r in quiet])
    more, need = rest.share - 1.2 * own, max(.0025, 3 * usual)
    if not (rest.free >= 20 and rest.hits >= 25 and more >= max(need, .4 * rest.share)
            and rest.run <= 6 and rest.even >= .8 and rest.steady >= .8
            and .8 <= rest.lumps <= 2.5 * max(1.0, rest.run)):
        return []
    if oven and rest.lumps < 1.2:
        return []
    firm = more >= 2 * need and rest.even > .99 and len(w.rows) >= 15
    return [Label("hopping", LIKELY if firm else MAYBE, 2, 80,
                  signs=("everywhere", "short", "steady"))]


# --------------------------------------------------------------------------- over time
class Names:
    """The names beside the picture. Shown is the median of the last three judgements (not named =
    0), so a name appears with the second judgement that has it and goes with the second that
    has not."""

    def __init__(self) -> None:
        self._last: List[List[Label]] = []

    def update(self, labels: Sequence[Label]) -> List[Label]:
        self._last = (self._last + [list(labels)])[-3:]
        out = []
        newest = {(x.kind, x.wifi): x for old in self._last for x in old}
        for key, x in newest.items():
            votes = sorted(max((y.sure for y in old if (y.kind, y.wifi) == key), default=0)
                           for old in self._last)
            sure = votes[len(votes) // 2] if len(votes) == 3 else 0
            if sure:
                out.append(replace(x, sure=sure))
        return out

    def vouch(self, x: Label) -> None:
        """Another judgement has made sure of this name: it need not wait for a second one."""
        self._last = [[*old, x] for old in (self._last or [[]])]

    def clear(self) -> None:
        self._last = []


def more_than(now: Window, before: Window) -> List[Tuple[int, int]]:
    """Where the band is clearly busier than in the rows ``before`` (the first 20 after the
    start), as channel ranges, the widest first. Works where no name is possible."""
    a, b = smooth(now), smooth(before)
    up = []
    for c in range(CHANNELS):
        if a[c] is None or b[c] is None:
            continue
        chance = math.sqrt(3 * max(b[c], .01)
                           * (1 / (5 * now.looks[c]) + 1 / (5 * before.looks[c])))
        if a[c] - b[c] > max(.04, 4 * chance):
            up.append(c)
    out: List[Tuple[int, int]] = []
    for c in up:
        if out and c - out[-1][1] <= 3:
            out[-1] = (out[-1][0], c)
        else:
            out.append((c, c))
    return sorted((x for x in out if x[1] - x[0] >= 2), key=lambda x: x[0] - x[1])
