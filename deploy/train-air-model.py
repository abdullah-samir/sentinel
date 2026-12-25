#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Train the model for the live picture of the air from the examples that its owner saved.

    venv/bin/python deploy/train-air-model.py [--out FILE]

It needs scikit-learn (``pip install -e '.[ml]'``), the appliance itself does not. It reads
``data/state/radio/air`` and writes ``data/models/air.json``: plain numbers that
``core/radio/air_model.py`` checks before it uses them. To train on another computer, copy the
folder with the examples into the same place there, and the file back.

The model has to pass an exam first. Every day is left out once and judged by a model that never
saw it: one minute gives many windows that are nearly alike, so a model would otherwise only
have to remember them. A kind passes with three examples from two days, when the model found
more of them than the rules did and named no more others wrongly. If none passes, nothing is
written. There are no invented recordings: they would only test our own assumptions.
"""
from __future__ import annotations

import argparse
import statistics
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from core.config import Config
from core.radio import air_model, air_rules, files
from core.radio.air_model import CLASSES, LABELS, Model
from core.radio.air_rules import Row
from core.radio.air_watch import unpacked
from core.radio.air_words import example_name

WINDOW, STEP = air_rules.MAX_ROWS, 10      # as many rows as the rules look at, every ten rows
Window = List[Row]


@dataclass(frozen=True)
class Example:
    kind: str
    day: str
    known: Tuple[int, ...]                 # Wi-Fi channels on which access points were read
    windows: Tuple[Window, ...]
    numbers: Tuple[List[float], ...]       # what a model learns from: one row for each window
    #                                        in which something may be named


# --------------------------------------------------------------------------- the examples
def read_example(path: Path) -> Optional[Example]:
    """None when the file is damaged, of another version, or too short for one window."""
    data = files.read_json(path, {}, limit=1_000_000)
    if not isinstance(data, dict) or data.get("v") != 1 or data.get("kind") not in CLASSES \
            or not isinstance(data.get("day"), str) or not isinstance(data.get("rows"), list):
        return None
    n, channels = data.get("passes"), data.get("channels")
    if n != air_rules.PASSES or type(channels) is not int or not 70 <= channels <= 126:
        return None
    rows = [unpacked(r, n, channels) for r in data["rows"]]
    if len(rows) < WINDOW or None in rows:
        return None
    known = data.get("known") if isinstance(data.get("known"), list) else []
    windows = tuple(rows[i - WINDOW:i] for i in range(WINDOW, len(rows) + 1, STEP))
    known = tuple(c for c in known if type(c) is int and 1 <= c <= 13)
    return Example(data["kind"], data["day"], known, windows,
                   tuple(filter(None, map(air_model.features, windows))))


def folds(examples: Sequence[Example]) -> Iterator[Tuple[List[Example], List[Example]]]:
    """(to learn from, to judge) for each day: a day is never on both sides."""
    for day in sorted({e.day for e in examples}):
        yield [e for e in examples if e.day != day], [e for e in examples if e.day == day]


# --------------------------------------------------------------------------- training
def fit(examples: Sequence[Example]) -> Optional[Model]:
    """A model of these examples, None when they are not of two kinds at least."""
    from sklearn.linear_model import LogisticRegression
    numbers = [row for e in examples for row in e.numbers]
    kinds = [CLASSES.index(e.kind) for e in examples for _row in e.numbers]
    if len(set(kinds)) < 2:
        return None
    columns = list(zip(*numbers))
    mean = [_short(statistics.fmean(c)) for c in columns]
    scale = [_short(s) if (s := statistics.pstdev(c)) >= 1e-6 else 1.0 for c in columns]
    table = [[(v - m) / s for v, m, s in zip(row, mean, scale)] for row in numbers]
    found = LogisticRegression(class_weight="balanced", max_iter=5000).fit(table, kinds)
    weights, bias = found.coef_.tolist(), found.intercept_.tolist()
    if len(weights) == 1:                      # of two kinds it only describes the second
        weights, bias = [[0.0] * len(mean), weights[0]], [0.0, bias[0]]
    return Model(date.today().isoformat(), len(examples), len({e.day for e in examples}),
                 tuple(CLASSES[i] for i in found.classes_), tuple(mean), tuple(scale),
                 tuple(tuple(map(_short, row)) for row in weights), tuple(map(_short, bias)))


def _short(value: float) -> float:
    return float(f"{value:.6g}")


# --------------------------------------------------------------------------- the exam
def _most(example: Example, say: Callable[[Window], Set[str]]) -> Set[str]:
    """The kinds that ``say`` gives to more than half of the windows."""
    votes = Counter(kind for w in example.windows for kind in say(w))
    return {kind for kind, n in votes.items() if 2 * n > len(example.windows)}


def _by_rules(example: Example) -> Set[str]:
    def say(w: Window) -> Set[str]:
        there = {x.kind for x in air_rules.verdict(w, example.known)[1]}
        return {kind for kind, label in LABELS.items() if label in there}
    return _most(example, say)


def _by_model(example: Example, model: Optional[Model]) -> Set[str]:
    def say(w: Window) -> Set[str]:
        label = air_model.seen(w, model) if model else None
        return {kind for kind, name in LABELS.items() if label and label.kind == name}
    return _most(example, say)


def examine(examples: Sequence[Example]) -> Dict[str, Dict[str, int]]:
    """For each kind that a model may name: how the model and the rules did."""
    said = []                                  # (kind, what the model said, what the rules said)
    for learn, judge in folds(examples):
        model = fit(learn)
        said += [(e.kind, _by_model(e, model), _by_rules(e)) for e in judge]
    out = {}
    for kind in LABELS:
        own = [x for x in said if x[0] == kind]
        others = [x for x in said if x[0] != kind]
        out[kind] = {"examples": len(own), "days": len({e.day for e in examples
                                                        if e.kind == kind}),
                     "found": sum(kind in m for _k, m, _r in own),
                     "by_rules": sum(kind in r for _k, _m, r in own),
                     "false": sum(kind in m for _k, m, _r in others),
                     "false_rules": sum(kind in r for _k, _m, r in others)}
    return out


def _count(n: int, thing: str) -> str:
    return f"{n} {thing}" if n == 1 else f"{n} {thing}s"


def in_words(kind: str, e: Dict[str, int]) -> str:
    had = (f"{example_name(kind)}: {_count(e['examples'], 'example')} from "
           f"{_count(e['days'], 'day')}. ")
    if e["examples"] < 3 or e["days"] < 2:
        return had + "Too few: it takes 3 examples from 2 days."
    return (f"{had}The model found {e['found']} of them, the rules {e['by_rules']}. Others that "
            f"were called so by mistake: {e['false']} by the model, {e['false_rules']} by the "
            "rules. " + ("Passed." if air_model.passes(e) else "Not passed."))


# --------------------------------------------------------------------------- the program
def as_file(model: Model, exam: Dict[str, Dict[str, int]]) -> dict:
    return {"v": air_model.VERSION, "rules": air_rules.RULES, "made": model.made,
            "examples": model.examples, "days": model.days,
            "features": list(air_model.FEATURES), "classes": list(model.classes),
            "mean": list(model.mean), "scale": list(model.scale),
            "weights": [list(row) for row in model.weights], "bias": list(model.bias),
            "exam": exam}


def main(argv: Optional[Sequence[str]] = None, config: Optional[Config] = None) -> int:
    config = config or Config()
    parser = argparse.ArgumentParser(description="Train the model for the live picture of the "
                                                 "air from the saved examples.")
    parser.add_argument("--out", type=Path, default=air_model.path(config),
                        help="where to write the model (default: %(default)s)")
    out = parser.parse_args(argv).out
    folder = files.folder(config) / "air"
    paths = sorted(folder.glob("*.json"))
    read = [read_example(p) for p in paths]
    examples = [e for e in read if e]
    if len(examples) < len(paths):
        print(f"Not used, because damaged or too short: "
              f"{_count(len(paths) - len(examples), 'file')} in {folder}.")
    if not examples:
        print(f"There are no examples in {folder}. Save some on the page Radio first.")
        return 1
    counts = Counter(e.kind for e in examples)
    print(f"{_count(len(examples), 'example')} from "
          f"{_count(len({e.day for e in examples}), 'day')}: "
          + ", ".join(f"{counts[k]} {example_name(k)}" for k in CLASSES if counts[k]) + ".")
    try:
        exam, model = examine(examples), fit(examples)
    except ImportError:
        print("This needs scikit-learn: venv/bin/pip install -e '.[ml]'")
        return 2
    print("The exam: each day was judged by a model that had not seen it.")
    for kind, result in exam.items():
        print("  " + in_words(kind, result))
    if model is None or not any(map(air_model.passes, exam.values())):
        print("Nothing was written: the rules alone are as good or better, or there are too few "
              "examples.")
        return 1
    data = as_file(model, exam)
    air_model.read(data)                       # what the box would refuse is never written
    files.write_json(out, data, durable=True)
    print(f"Written: {out}. The live picture reads it when the dashboard starts again, a scan "
          "at once.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
