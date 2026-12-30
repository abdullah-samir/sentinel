# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Recordings of invented air and their studies, in the shapes that ``core/radio/air_record.py``
and ``air_study.py`` write, for the pages and downloads::

    rec = recording(60, download=(20, 40))         # a minute, somebody downloads in the middle
    save(config, rec, study(rec))                  # ... as it would lie on the card

The study here is only good enough for a page to show something: its numbers are counted, its
sentences are fixed. The real one has its own tests."""
from __future__ import annotations

import gzip
import json
import random
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple

AT = 1798290600.0                          # 26 December 2026
FIRST, CHANNELS = 1, 80                    # 2401 to 2480 MHz
ANNOUNCING = (2, 26, 80)

Span = Optional[Tuple[float, float]]       # seconds


def _hex(bits: Sequence[bool]) -> str:
    return f"{int(''.join('01'[b] for b in bits), 2):0{len(bits) // 4}x}"


def recording(seconds: float = 60, *, each: float = .1, seed: int = 1, download: Span = None,
              oven: Span = None, music: Span = None, pause: Span = None, one_radio: bool = False,
              adapter: bool = False, rec_id: str = "20261226-151000-4f3a", name: str = "Kitchen",
              share: float = .5, **more: Any) -> dict:
    """An ordinary evening: some Wi-Fi on channel 6 and the calls of Bluetooth. ``each``: seconds
    from one look to the next."""
    dice = random.Random(seed)
    usual = [.02 if n in ANNOUNCING else .03 if 28 <= n <= 46 else .001 for n in range(84)]
    kinds = []
    for span, places, chance in ((download, range(53, 72), share), (oven, range(41, 72), .4),
                                 (music, range(2, 81), .05)):
        if span:
            busy = [max(u, chance) if n in places else u for n, u in enumerate(usual)]
            kinds.append((span, busy[FIRST:FIRST + CHANNELS]))
    usual = usual[FIRST:FIRST + CHANNELS]
    rows: List[list] = []
    heard: List[list] = []
    for i in range(1, round(seconds / each) + 1):
        t = i * each
        if pause and pause[0] < t <= pause[1]:
            continue
        chances = next((busy for (a, b), busy in kinds if a <= t < b), usual)
        sides = [_hex([dice.random() < p for p in chances]) for _ in range(1 if one_radio else 2)]
        rows.append([round(1000 * t), sides[0], None if one_radio else sides[1]])
    for i in range(round(seconds * 10)):
        t = i / 10
        if not (pause and pause[0] < t <= pause[1]):
            frames = dice.randint(60, 140) * (4 if download and download[0] <= t < download[1] else 1)
            heard.append([round(1000 * t), frames, frames * 380, 0])
    names = [{"kind": "wifi", "name": "Wi-Fi, channel 6", "short": "Wi-Fi, ch 6", "sure": "sure",
              "from_ms": 0, "to_ms": round(1000 * seconds), "lo": 2428, "hi": 2446}]
    for span, new in ((download, {"kind": "wifi", "name": "Wi-Fi, channel 11", "sure": "likely",
                                  "short": "Wi-Fi, ch 11", "lo": 2453, "hi": 2471}),
                      (oven, {"kind": "oven", "name": "Microwave oven", "short": "Microwave",
                              "sure": "maybe", "lo": 2441, "hi": 2471}),
                      (music, {"kind": "hopping", "name": "Bluetooth in use", "sure": "likely",
                               "short": "Bluetooth", "lo": 2402, "hi": 2480})):
        if span:
            names.append({**new, "from_ms": round(1000 * span[0]), "to_ms": round(1000 * span[1])})
    air = {"channel": 6, "from_ms": 900, "to_ms": round(1000 * seconds), "why": "", "points": 3,
           "senders": [{"key": "02:00:00:00:00:20", "name": "camera"},
                       {"key": "02:00:00:00:00:30", "name": "lamp"}],
           "seconds": [[s, [[0, dice.randint(40, 60), 60000, dice.randint(90000, 150000), 0],
                            [1, 2, 200, 4000, 0], [-1, 30, 20000, 90000, 1]]]
                       for s in range(1, int(seconds))]} if adapter else None
    return {"v": 1, "id": rec_id, "name": name, "at": AT, "seconds": seconds, "own_channel": 6,
            "mode": "r", "first": FIRST, "channels": CHANNELS, "fast": round(1 / each, 1),
            "rows": rows, "heard": heard, "names": names, "air": air, "note": "",
            "pauses": [[round(1000 * pause[0]), round(1000 * pause[1]), "scan"]] if pause else [],
            **more}


def _share(rows: List[Tuple[int, List[int], int]], places: Sequence[int]) -> Tuple[float, ...]:
    """Mean, busiest second, and share of the seconds that were busy (a tenth of the looks)."""
    by_second: dict = {}
    for ms, hits, looks in rows:
        s = by_second.setdefault(ms // 1000, [0, 0])
        s[0] += sum(hits[p] for p in places)
        s[1] += looks * len(places)
    shares = [a / b for a, b in by_second.values() if b]
    return tuple(round(v, 4) for v in (sum(shares) / len(shares), max(shares),
                                       sum(s >= .1 for s in shares) / len(shares)))


def study(rec: dict, **more: Any) -> dict:
    rows = []
    for ms, a, b in rec["rows"]:
        sides = [[int(c) for c in f"{int(h, 16):0{CHANNELS}b}"] for h in (a, b) if h]
        rows.append((ms, [sum(x) for x in zip(*sides)], len(sides)))
    mhz = [[2400 + n, *_share(rows, [n - FIRST])] for n in range(FIRST, FIRST + CHANNELS)]
    wifi = []
    for channel in range(1, 14):
        mean, worst, busy = _share(rows, [p - FIRST for p in range(7 + 5 * channel - 8,
                                                                   7 + 5 * channel + 9)
                                          if FIRST <= p < FIRST + CHANNELS])
        wifi.append({"channel": channel, "busy": mean, "worst": worst, "seconds": busy})
    calm = min((wifi[0], wifi[5], wifi[10]), key=lambda w: w["busy"])["channel"]
    events = [{"ms": n["from_ms"], "lo": n["lo"], "hi": n["hi"],
               "words": f"Much busier from here on: {n['lo']} to {n['hi']} MHz."}
              for n in rec["names"] if n["from_ms"]]
    return {"v": 1, "id": rec["id"], "level": "none",
            "sentence": "An ordinary minute: some Wi-Fi on your channel 6 and little else.",
            "more": ["Channel 1 was the calmest of 1, 6 and 11.",
                     "Bluetooth called at its three places now and then."],
            "busy": {"mhz": mhz, "wifi": wifi,
                     "calmest": {"channel": calm, "clear": True, "words":
                                 f"Channel {calm} was the calmest: 1 of 100 looks heard something, "
                                 "on channel 6 it was 3."}},
            "names": rec["names"], "events": events,
            "repeats": [{"lo": 2478, "hi": 2482, "every_s": 1.28, "words":
                         "Something at 2480 MHz comes back every 1.28 seconds."}],
            "wifi_heard": {"mean": 96, "most": 412, "kb_s": 38, "kicks": 0},
            "air": {"channel": 6, "free": .71, "others": .09, "unknown_points": 3, "own": [
                {"key": "02:00:00:00:00:20", "name": "camera", "share": .12, "frames": 5120},
                {"key": "02:00:00:00:00:30", "name": "lamp", "share": .004, "frames": 210}]}
            if rec["air"] else None, **more}


def folder(config) -> Path:
    return Path(config.root) / "data" / "state" / "radio" / "air" / "recordings"


def save(config, rec: dict, studied: Optional[dict] = None) -> str:
    folder(config).mkdir(parents=True, exist_ok=True)
    (folder(config) / f"{rec['id']}.json.gz").write_bytes(gzip.compress(json.dumps(rec).encode()))
    about = {"v": 1, **{k: rec[k] for k in ("name", "at", "seconds")}, "adapter": bool(rec["air"]),
             "band": rec.get("band", "2.4")}
    (folder(config) / f"{rec['id']}.about.json").write_text(json.dumps(about))
    if studied is not None:
        (folder(config) / f"{rec['id']}.study.json").write_text(json.dumps(studied))
    return rec["id"]
