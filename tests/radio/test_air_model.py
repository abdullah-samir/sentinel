# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who may say "likely": the cap on the two unproven names, the model file and its exam. No
model here has learned anything: its weights are written by hand, so that it always or never
answers with one kind."""
import copy
import importlib.util
import json
import logging
import sys
from pathlib import Path

import pytest

from core.config import Config
from core.radio import air_model, air_rules
from core.radio.air_rules import LIKELY, MAYBE, SURE, Label
from core.radio.air_watch import packed
from tests.radio.air_frames import Air


def rows(n=20, seed=1, **scene):
    air = Air(seed)
    return [air_rules.read_row(air.frame(**scene), 10, .001) for _ in range(n)]


def exam(**more):
    return {"examples": 4, "days": 2, "found": 4, "by_rules": 2, "false": 0, "false_rules": 0,
            **more}


def file(answer="oven", **more):
    """A sound model file. This one says ``answer`` whatever it sees."""
    n = len(air_model.FEATURES)
    classes = list(air_model.CLASSES)
    return {"v": 1, "rules": air_rules.RULES, "made": "2027-01-20", "examples": 24, "days": 3,
            "features": list(air_model.FEATURES), "classes": classes, "mean": [0.0] * n,
            "scale": [1.0] * n, "weights": [[0.0] * n for _ in classes],
            "bias": [9.0 if k == answer else 0.0 for k in classes],
            "exam": {"oven": exam(), "music": exam()}, **more}


def install(tmp_path, data):
    config = Config(root=tmp_path)
    path = air_model.path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return config


def kinds(labels):
    return {x.kind: x.sure for x in labels}


# --------------------------------------------------------------------------- #
# without a model
# --------------------------------------------------------------------------- #
def test_oven_and_bluetooth_in_use_are_maybe_at_most_without_a_model():
    given = [Label("wifi", SURE, 29, 45, 6), Label("oven", LIKELY, 43, 67),
             Label("hopping", LIKELY, 2, 80), Label("beacons", LIKELY, 2, 80),
             Label("steady", LIKELY, 70, 72)]
    assert kinds(air_model.settle(given, rows())) == {
        "wifi": SURE, "oven": MAYBE, "hopping": MAYBE, "beacons": LIKELY, "steady": LIKELY}
    assert given[1].sure == LIKELY             # what the rules said is not changed


def test_no_file_is_no_fault(tmp_path, caplog):
    assert air_model.load(Config(root=tmp_path)) == (None, "")
    assert not caplog.records


# --------------------------------------------------------------------------- #
# a class that has passed
# --------------------------------------------------------------------------- #
def test_a_class_that_passed_makes_likely_out_of_maybe_and_never_sure():
    model = air_model.read(file("oven"))
    for sure in (MAYBE, LIKELY, SURE):
        given = [Label("oven", sure, 43, 67)]
        assert kinds(air_model.settle(given, rows(oven=True), model)) == {"oven": LIKELY}


def test_a_class_that_passed_names_what_the_rules_do_not_name():
    window = rows(oven=True)
    model = air_model.read(file("oven"))
    found = air_model.settle([Label("beacons", LIKELY, 2, 80)], window, model)
    assert kinds(found) == {"beacons": LIKELY, "oven": MAYBE}
    # "unknown" was the lack of a name for the same patch
    assert kinds(air_model.settle([Label("unknown", MAYBE, 43, 67)], window, model)) \
        == {"oven": MAYBE}
    # ... elsewhere it stays
    assert kinds(air_model.settle([Label("unknown", MAYBE, 5, 9)], window, model)) \
        == {"unknown": MAYBE, "oven": MAYBE}
    music = air_model.read(file("music"))
    assert kinds(air_model.settle([], rows(music=True), music)) == {"hopping": MAYBE}


def test_the_model_replaces_no_other_name():
    model = air_model.read(file("oven"))
    given = [Label("wifi", SURE, 53, 71, 11)]
    assert air_model.settle(given, rows(download=11), model) == given


def test_a_neighbour_that_only_touches_the_patch_is_not_its_name():
    given = [Label("wifi", LIKELY, 29, 45, 6)]
    found = air_model.settle(given, rows(oven=True), air_model.read(file("oven")))
    assert kinds(found) == {"wifi": LIKELY, "oven": MAYBE}


def test_an_oven_needs_a_patch_where_ovens_are():
    model = air_model.read(file("oven"))
    assert air_model.settle([], rows(quiet=True), model) == []
    assert air_model.settle([], rows(download=1, own_wifi=False), model) == []


@pytest.mark.parametrize("scene", [{"full": .6}, {"stuck": True}, {"one_dead": True}])
def test_the_model_is_silent_where_the_rules_give_a_reason(scene):
    window = rows(oven=True, **scene)
    assert air_rules.verdict(window)[0]
    assert air_model.features(window) == []
    assert air_model.settle([], window, air_model.read(file("oven"))) == []


def test_too_few_rows_say_nothing():
    window = rows(9, oven=True)
    assert air_model.features(window) == []
    assert air_model.settle([], window, air_model.read(file("oven"))) == []


def test_a_model_that_is_not_certain_changes_nothing():
    unsure = air_model.read(file("oven", bias=[1.0, 1.0, 1.0, 2.0, 1.0]))
    given = [Label("oven", MAYBE, 43, 67)]
    assert air_model.settle(given, rows(oven=True), unsure) == given


@pytest.mark.parametrize("why, result", [
    ("no recordings", exam(examples=0, days=0, found=0, by_rules=0)),
    ("two are too few", exam(examples=2, found=2, by_rules=0)),
    ("one day only", exam(days=1)),
    ("as good as the rules", exam(found=2)),
    ("more false ones than the rules", exam(false=1)),
    ("found more than there were", exam(found=5))])
def test_a_class_that_did_not_pass_is_silent(why, result):
    # music has passed, so the file is used; the oven has not
    model = air_model.read(file("oven", exam={"oven": result, "music": exam()}))
    assert model.passed == {"music"}
    given = [Label("oven", LIKELY, 43, 67)]
    assert kinds(air_model.settle(given, rows(oven=True), model)) == {"oven": MAYBE}
    with pytest.raises(ValueError, match="not better than the rules"):
        air_model.read(file("oven", exam={"oven": result}))


# --------------------------------------------------------------------------- #
# the numbers
# --------------------------------------------------------------------------- #
def test_the_numbers_tell_what_they_are_called():
    def of(**scene):
        found = air_model.features(rows(**scene))
        assert len(found) == len(air_model.FEATURES)
        return dict(zip(air_model.FEATURES, found))
    oven, download, music, calm = of(oven=True), of(download=11), of(music=True), of()
    assert 15 <= oven["width"] <= 32 and .3 <= oven["top"] <= .56 and oven["awake"] == 1
    assert oven["beat"] < .5 < download["beat"]                # far more regular than chance
    assert download["flat"] > oven["flat"]                     # a table, a bell
    assert music["share"] > 5 * calm["share"] and music["steady"] > .9
    assert (calm["width"], calm["top"], calm["beat"]) == (0, 0, 1)
    assert oven["own"] == pytest.approx(.001)


# --------------------------------------------------------------------------- #
# the file
# --------------------------------------------------------------------------- #
def test_a_sound_file_is_read(tmp_path):
    model, why = air_model.load(install(tmp_path, file()))
    assert why == "" and (model.made, model.examples, model.days) == ("2027-01-20", 24, 3)
    assert model.passed == {"oven", "music"}
    assert sum(model.shares([0.0] * 12).values()) == pytest.approx(1)


def test_a_file_may_know_fewer_kinds():
    small = file(classes=["quiet", "oven"], weights=[[0.0] * 12] * 2, bias=[0.0, 9.0])
    model = air_model.read(small)
    assert model.classes == ("quiet", "oven") and model.passed == {"oven"}


def _with(key, value):
    data = copy.deepcopy(file())
    data[key] = value
    return data


BAD = {
    "cut off": json.dumps(file())[:200],
    "not a number": _with("bias", [float("nan"), 0, 0, 0, 0]),
    "endless": _with("mean", [float("inf")] + [0.0] * 11),
    "absurd": _with("mean", [10 ** 400] + [0.0] * 11),
    "another version": _with("v", 2),
    "other rules": _with("rules", air_rules.RULES + 1),
    "swapped features": _with("features", [*air_model.FEATURES[1::-1], *air_model.FEATURES[2:]]),
    "swapped classes": _with("classes", [*air_model.CLASSES[1::-1], *air_model.CLASSES[2:]]),
    "unknown class": _with("classes", ["quiet", "download", "music", "oven", "drone"]),
    "wrong shape": _with("weights", [[0.0] * 11] * 5),
    "a row is missing": _with("weights", [[0.0] * 12] * 4),
    "a scale of zero": _with("scale", [0.0] * 12),
    "text": _with("weights", [["1"] * 12] * 5),
    "no exam": _with("exam", None),
    "a damaged exam": _with("exam", {"oven": {"examples": "4"}}),
    "no date": _with("made", "<b>today</b>"),
    "a list": "[1, 2]",
    "empty": "",
    "2 MB": json.dumps({**file(), "more": "x" * 2_000_000}),
}


@pytest.mark.parametrize("name", BAD)
def test_a_bad_file_leaves_the_rules_alone(tmp_path, name, caplog):
    config = install(tmp_path, BAD[name])
    air_model._told.clear()
    with caplog.at_level(logging.WARNING, "sentinel.radio"):
        for _ in range(3):
            model, why = air_model.load(config)
            assert model is None and why
    assert len(caplog.records) == 1            # said once, not at every start of the picture
    window = rows(oven=True)
    found = air_rules.verdict(window)[1]
    assert air_model.settle(found, window, model) == air_model.settle(found, window)


# --------------------------------------------------------------------------- #
# the training script
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def train():
    pytest.importorskip("sklearn")
    path = Path(__file__).resolve().parents[2] / "deploy" / "train-air-model.py"
    spec = importlib.util.spec_from_file_location("train_air_model", path)
    module = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    del sys.modules[spec.name]


def odd_oven(n, seed):
    """An oven whose beat does not show, so that the rules only see something unknown."""
    air = Air(seed)
    out = rows(n, seed)
    for row in out:
        for side in (row.a, row.b):
            for ch in range(43, 68):
                side[ch] = max(side[ch], sum(air.random.random() < .45 - abs(ch - 55) * .02
                                             for _ in range(10)))
    return out


def save(config, kind, day, window, name="aaaaaa"):
    folder = Path(config.root) / "data" / "state" / "radio" / "air"
    folder.mkdir(parents=True, exist_ok=True)
    data = {"v": 1, "kind": kind, "day": day, "passes": 10, "channels": 80, "known": [6],
            "rows": [packed(r) for r in window]}
    (folder / f"{kind}-{day.replace('-', '')}-{name}.json").write_text(json.dumps(data))


DAYS = ("2027-01-14", "2027-01-15", "2027-01-16")


def test_a_kind_that_the_model_knows_better_than_the_rules_passes(tmp_path, train, capsys):
    config = Config(root=tmp_path)
    for n, day in enumerate(DAYS):
        save(config, "quiet", day, rows(60, 10 + n))
        save(config, "download", day, rows(60, 20 + n, download=11))
        save(config, "oven", day, odd_oven(60, 30 + n))
    assert train.main([], config) == 0
    said = capsys.readouterr().out
    assert "Microwave oven: 3 examples from 3 days. The model found " in said
    assert "of them, the rules 0." in said and "0 by the model, 0 by the rules. Passed." in said
    assert "Bluetooth music: 0 examples from 0 days. Too few" in said
    model, why = air_model.load(config)
    assert why == "" and model.passed == {"oven"} and (model.examples, model.days) == (9, 3)
    window = odd_oven(20, 99)
    found = air_rules.verdict(window, (6,))[1]
    assert "oven" not in kinds(found)
    assert kinds(air_model.settle(found, window, model))["oven"] == MAYBE


def test_a_model_that_is_only_as_good_as_the_rules_is_not_written(tmp_path, train, capsys):
    config = Config(root=tmp_path)
    for n, day in enumerate(DAYS):
        save(config, "quiet", day, rows(20, 10 + n))
        save(config, "oven", day, rows(20, 30 + n, oven=True))
    assert train.main([], config) == 1
    assert "Not passed." in capsys.readouterr().out
    assert not air_model.path(config).exists()


def test_examples_of_one_day_are_no_exam(tmp_path, train, capsys):
    config = Config(root=tmp_path)
    for n in range(3):
        save(config, "quiet", DAYS[0], rows(20, 10 + n), f"aaaaa{n}")
        save(config, "oven", DAYS[0], odd_oven(20, 30 + n), f"bbbbb{n}")
    assert train.main([], config) == 1
    assert "3 examples from 1 day. Too few: it takes 3 examples from 2 days." \
        in capsys.readouterr().out
    assert not air_model.path(config).exists()


def test_a_day_is_never_on_both_sides(train):
    examples = [train.Example(kind, day, (), (), ()) for day in DAYS * 2
                for kind in ("quiet", "oven")]
    seen = []
    for learn, judge in train.folds(examples):
        assert not {e.day for e in learn} & {e.day for e in judge}
        assert len(learn) + len(judge) == len(examples)
        seen += judge
    assert len(seen) == len(examples)


def test_files_that_cannot_be_used_are_left_out(tmp_path, train, capsys):
    config = Config(root=tmp_path)
    save(config, "quiet", DAYS[0], rows(20))
    save(config, "oven", DAYS[0], rows(19))                    # too short for one window
    folder = tmp_path / "data" / "state" / "radio" / "air"
    (folder / "oven-20270114-cccccc.json").write_text('{"v": 1, "kind": "oven", "rows": [[')
    (folder / "music-20270114-cccccc.json").write_text(json.dumps(
        {"v": 1, "kind": "music", "day": DAYS[0], "passes": 10, "channels": 80,
         "rows": [["x", "", ""]] * 30}))
    good = json.loads((folder / "quiet-20270114-aaaaaa.json").read_text())
    none = [[None, "0" * 84, "0" * 84]] * 45
    for i, wrong in enumerate(({"passes": 0, "rows": none}, {"passes": -1},
                               {"channels": 10 ** 400}, {"channels": 0})):
        (folder / f"quiet-20270114-{i:06x}.json").write_text(json.dumps({**good, **wrong}))
    assert train.main([], config) == 1
    said = capsys.readouterr().out
    assert "7 files in" in said and "1 example from 1 day: 1 Nothing special." in said


def test_odd_channels_in_an_example_are_no_channels(tmp_path, train):
    path = tmp_path / "x.json"
    path.write_text(json.dumps({"v": 1, "kind": "quiet", "day": DAYS[0], "passes": 10,
                                "channels": 80, "known": [6, 10 ** 400, 0, 14, True, "1"],
                                "rows": [packed(r) for r in rows(20)]}))
    assert train.read_example(path).known == (6,)


def test_without_examples_it_says_where_they_come_from(tmp_path, train, capsys):
    assert train.main([], Config(root=tmp_path)) == 1
    assert "Save some on the page Radio first." in capsys.readouterr().out
