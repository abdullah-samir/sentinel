"""resolve_order — topological ordering by produces->consumes, stable tiebreak,
and cycle detection. Plus the Manifest consumes/produces fields default empty."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

import pytest

from core.module import Manifest
from core.ordering import CycleError, resolve_order


@dataclass
class _Spec:
    """Lightweight stand-in exposing a .manifest-like duck via attributes."""
    name: str
    produces: List[str] = field(default_factory=list)
    consumes: List[str] = field(default_factory=list)


def names(result):
    return [r.name for r in result]


# --- Manifest fields ------------------------------------------------------
def test_manifest_consumes_produces_default_empty():
    m = Manifest(name="red.x", category="red", title="X", description="d")
    assert m.consumes == [] and m.produces == []
    # independent lists per instance (no shared mutable default)
    m.consumes.append("c")
    m2 = Manifest(name="red.y", category="red", title="Y", description="d")
    assert m2.consumes == []


# --- topological correctness ---------------------------------------------
def test_producer_before_consumer():
    a = _Spec("red.scan", produces=["host"])
    b = _Spec("red.enum", consumes=["host"], produces=["service"])
    c = _Spec("red.web", consumes=["service"])
    out = names(resolve_order([c, b, a]))           # deliberately shuffled
    assert out.index("red.scan") < out.index("red.enum") < out.index("red.web")


def test_unproduced_capability_imposes_no_constraint():
    # consuming a capability nobody produces is fine (external / launch target)
    a = _Spec("red.a", consumes=["external"])
    b = _Spec("red.b")
    out = names(resolve_order([a, b]))
    assert set(out) == {"red.a", "red.b"}           # no crash, both present


def test_multiple_producers_all_precede_consumer():
    p1 = _Spec("red.p1", produces=["cap"])
    p2 = _Spec("red.p2", produces=["cap"])
    c = _Spec("red.c", consumes=["cap"])
    out = names(resolve_order([c, p2, p1]))
    assert out.index("red.c") == 2                  # consumer last
    assert set(out[:2]) == {"red.p1", "red.p2"}


# --- stable tiebreak ------------------------------------------------------
def test_stable_tiebreak_by_name():
    # no constraints among three -> deterministic alphabetical by name
    mods = [_Spec("red.c"), _Spec("red.a"), _Spec("red.b")]
    assert names(resolve_order(mods)) == ["red.a", "red.b", "red.c"]
    # independent of input order
    assert names(resolve_order(list(reversed(mods)))) == ["red.a", "red.b", "red.c"]


def test_tiebreak_within_dependency_levels():
    root = _Spec("red.root", produces=["x"])
    # two consumers of x, should come after root, in name order
    c2 = _Spec("red.zeta", consumes=["x"])
    c1 = _Spec("red.alpha", consumes=["x"])
    out = names(resolve_order([c2, c1, root]))
    assert out == ["red.root", "red.alpha", "red.zeta"]


# --- cycles ---------------------------------------------------------------
def test_cycle_raises():
    a = _Spec("red.a", produces=["x"], consumes=["y"])
    b = _Spec("red.b", produces=["y"], consumes=["x"])
    with pytest.raises(CycleError):
        resolve_order([a, b])


def test_self_cycle_is_ignored_not_a_cycle():
    # a module that consumes its own output must not deadlock the sort
    a = _Spec("red.a", produces=["x"], consumes=["x"])
    assert names(resolve_order([a])) == ["red.a"]


def test_duplicate_names_rejected():
    with pytest.raises(ValueError):
        resolve_order([_Spec("red.a"), _Spec("red.a")])


def test_empty_input():
    assert resolve_order([]) == []
