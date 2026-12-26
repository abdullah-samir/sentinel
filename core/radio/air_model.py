# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How sure may the box be of a microwave oven, or of Bluetooth in use?

The names in the picture come from the rules in ``air_rules``. Nobody has checked these two
against real senders yet, so on their own they are "maybe" at most (:func:`settle`).

A trained model can make "likely" out of that. It is a file that the owner makes from saved
examples (``deploy/train-air-model.py``), ``data/models/air.json``, plain numbers in JSON: twelve
numbers that can be explained (:data:`FEATURES`), weighted and added up for each kind of
example. The file carries its own exam: how many real recordings of days that the model had
never seen it named rightly, and how many the rules did. A kind in which it was not better
than the rules stays silent. The model never says "sure", never replaces another name, and
says nothing where the rules refuse to name anything.
"""
from __future__ import annotations

import logging
import math
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from core.radio import air_rules, files
from core.radio.air_rules import LIKELY, MAYBE, Block, Judgement, Label, Row

log = logging.getLogger("sentinel.radio")

VERSION = 1
FILE_MAX = 100_000                         # bytes; a real one has about 2,000
CLASSES = ("quiet", "download", "music", "oven", "other")      # the kinds of saved examples
LABELS = {"oven": "oven", "music": "hopping"}      # those it may name, as the rules call them
# The first five are about the highest patch where ovens are, the next five about the stray
# hits beside all patches, then the level of the quiet part of the band and this box's sending.
FEATURES = ("width", "top", "flat", "beat", "awake", "share", "even", "run", "steady", "lumps",
            "floor", "own")
OVEN_PLACE = (38, 70)                      # 2438 to 2470 MHz: the middle of an oven's patch
ENOUGH = .8                                # share of a kind from which on the model speaks
_BIGGEST = 1e6                             # no honest number in the file is larger


@dataclass(frozen=True)
class Model:
    made: str                              # the day of the training
    examples: int
    days: int
    classes: Tuple[str, ...]
    mean: Tuple[float, ...]
    scale: Tuple[float, ...]
    weights: Tuple[Tuple[float, ...], ...]
    bias: Tuple[float, ...]
    passed: FrozenSet[str] = frozenset()   # classes that were better than the rules

    def shares(self, numbers: Sequence[float]) -> Dict[str, float]:
        """How well the numbers fit each class; together 1."""
        x = [(v - m) / s for v, m, s in zip(numbers, self.mean, self.scale)]
        z = [b + sum(w * v for w, v in zip(row, x)) for row, b in zip(self.weights, self.bias)]
        top = max(z)
        parts = [math.exp(v - top) for v in z]
        return {k: v / sum(parts) for k, v in zip(self.classes, parts)}


# --------------------------------------------------------------------------- #
# what the model looks at
# --------------------------------------------------------------------------- #
def _judged(rows: Sequence[Row]) -> Optional[Judgement]:
    """The newest rows; None when nothing may be named in them, for whatever reason."""
    if len(rows) < air_rules.MIN_ROWS or air_rules.radios(rows):
        return None
    j = air_rules.judge(rows[-air_rules.MAX_ROWS:])
    return None if j is None or any(x.kind == "everything" for x in j.labels) else j


def _patch(j: Judgement) -> Optional[Block]:
    low, high = OVEN_PLACE
    there = [b for b in j.blocks if low <= b.middle <= high]
    return max(there, key=lambda b: b.top) if there else None


def _numbers(j: Judgement) -> List[float]:
    b, s = _patch(j), j.stray
    # a beat that cannot be judged counts as none: 1 is what chance gives
    patch = [float(b.width), b.top, b.flat, 1.0 if b.beat is None else b.beat, b.awake] \
        if b else [0.0, 0.0, 0.0, 1.0, 0.0]
    return [*patch, s.share, s.even, s.run, s.steady, s.lumps, j.floor, j.own]


def features(rows: Sequence[Row]) -> List[float]:
    """The numbers of :data:`FEATURES` for the newest 20 rows, [] when nothing may be named."""
    j = _judged(rows)
    return _numbers(j) if j else []


# --------------------------------------------------------------------------- #
# what it may say
# --------------------------------------------------------------------------- #
def seen(rows: Sequence[Row], model: Model) -> Optional[Label]:
    """What the model alone would say, whether or not it has passed: the exam asks this too."""
    j = _judged(rows)
    if j is None:
        return None
    shares, patch = model.shares(_numbers(j)), _patch(j)
    if shares.get("oven", 0.0) >= ENOUGH and patch:
        return Label("oven", MAYBE, patch.lo, patch.hi, signs=("model",))
    if shares.get("music", 0.0) >= ENOUGH:
        return Label("hopping", MAYBE, 2, 80, signs=("model",))
    return None


def settle(labels: Sequence[Label], rows: Sequence[Row],
           model: Optional[Model] = None) -> List[Label]:
    """The labels of the rules with the certainty that they deserve. ``rows``: the window they
    were made from."""
    out = [replace(x, sure=min(x.sure, MAYBE)) if x.kind in LABELS.values() else x
           for x in labels]
    # a model that has learned from whole sweeps knows nothing about those that were added up
    split = any(r.split for r in rows[-air_rules.MAX_ROWS:])
    mine = seen(rows, model) if model and not split else None
    if mine is None or mine.kind not in {LABELS[k] for k in model.passed}:
        return out

    def there(x: Label) -> bool:               # it covers half of the same patch or more
        return 2 * (min(x.hi, mine.hi) - max(x.lo, mine.lo) + 1) >= mine.hi - mine.lo + 1
    if any(x.kind == mine.kind for x in out):
        return [replace(x, sure=LIKELY) if x.kind == mine.kind and there(x) else x for x in out]
    if mine.kind == "oven":
        if any(x.kind in ("wifi", "steady") and there(x) for x in out):
            return out                         # that patch has a name already
        out = [x for x in out if x.kind != "unknown" or not there(x)]
    return [*out, mine]


# --------------------------------------------------------------------------- #
# the file
# --------------------------------------------------------------------------- #
def path(config) -> Path:
    return Path(config.models_dir) / "air.json"


def passes(exam: Mapping[str, Any]) -> bool:
    """May a class speak? ``exam``: of so many ``examples`` from so many ``days`` it ``found``
    these, the rules ``by_rules``; it named ``false`` others wrongly, the rules ``false_rules``."""
    n = {k: _whole(exam.get(k), 0) for k in ("examples", "days", "found", "by_rules", "false",
                                             "false_rules")}
    return n["examples"] >= 3 and n["days"] >= 2 and n["by_rules"] < n["found"] <= n["examples"] \
        and n["false"] <= n["false_rules"]


def _whole(value: Any, low: int) -> int:
    if type(value) is not int or not low <= value <= 100_000:
        raise ValueError("a count in it is not possible")
    return value


def _row(values: Any, length: int, low: float = -_BIGGEST) -> Tuple[float, ...]:
    if not isinstance(values, list) or len(values) != length:
        raise ValueError("it has the wrong shape")
    for v in values:
        if type(v) not in (int, float) or not low <= v <= _BIGGEST:    # refuses NaN as well
            raise ValueError("a number in it is not possible")
    return tuple(float(v) for v in values)


def read(data: Any) -> Model:
    """The model in this JSON. ``ValueError`` with the reason when it cannot be used."""
    if not isinstance(data, dict):
        raise ValueError("it is damaged or too big")
    if data.get("v") != VERSION or data.get("rules") != air_rules.RULES:
        raise ValueError("it was made for another version of Sentinel; train it again")
    if data.get("features") != list(FEATURES):
        raise ValueError("it looks at other numbers than this version")
    classes = data.get("classes")
    if not isinstance(classes, list) or len(classes) < 2 \
            or classes != [k for k in CLASSES if k in classes]:
        raise ValueError("it knows other kinds of examples than this version")
    made = str(data.get("made"))
    if not re.fullmatch(r"20\d\d-[01]\d-[0-3]\d", made):
        raise ValueError("it does not say when it was made")
    weights = data.get("weights")
    if not isinstance(weights, list) or len(weights) != len(classes):
        raise ValueError("it has the wrong shape")
    exam = data.get("exam") if isinstance(data.get("exam"), dict) else {}
    passed = frozenset(k for k in LABELS if k in classes and isinstance(exam.get(k), dict)
                       and passes(exam[k]))
    if not passed:
        raise ValueError("in its exam it was not better than the rules")
    n = len(FEATURES)
    return Model(made, _whole(data.get("examples"), 1), _whole(data.get("days"), 1),
                 tuple(classes), _row(data.get("mean"), n),
                 _row(data.get("scale"), n, 1 / _BIGGEST),
                 tuple(_row(w, n) for w in weights), _row(data.get("bias"), len(classes)), passed)


_told: set = set()                         # reasons that are in the log already


def load(config) -> Tuple[Optional[Model], str]:
    """The owner's model, or None and why ("" when there is just none). Reads a file, so on
    the engine it belongs into a job."""
    file = path(config)
    if not os.path.exists(file):
        return None, ""
    try:
        return read(files.read_json(file, limit=FILE_MAX)), ""
    except ValueError as e:
        why = str(e)
    if why not in _told:
        _told.add(why)
        log.warning("the model for the air (%s) is not used: %s. The rules go on.", file, why)
    return None, why
