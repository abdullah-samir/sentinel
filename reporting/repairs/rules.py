# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which finding belongs to which thing to do: ``workflows/repairs.yaml``, read and checked.

The table is data, so that a new module needs a few lines there and no code here. It is
checked when it is loaded, loudly: a rule with a typing error would let findings slip into
the wrong thing to do, or into none, and nobody would notice.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml

from core.baseline import _is_kev, _signature, is_derived
from core.detect.targets import classify
from core.findings import finding_class, is_chain_finding
from core.schema import SEVERITY_RANK

FILE = Path(__file__).resolve().parents[2] / "workflows" / "repairs.yaml"
OTHER = "other"                            # the action for what no rule knows
COMPUTERS, NETWORK, PERSONAL, ANY = "computers", "network", "personal", "any"
# Which steps a kind of device gets (core.device_kinds). A smart-home hub is a computer, but
# its owner updates it like any other small device: in its app.
_SORTS = {"appliance": COMPUTERS, "computer": COMPUTERS, "server": COMPUTERS,
          "router": NETWORK, "access_point": NETWORK, "switch": NETWORK, "phone": PERSONAL}
_UDP = {69, 137, 161}                      # the services of the table that talk UDP
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)     # the same, ten times as fast
_PER = ("device", "software", "finding")
_FIELDS = ("type", "module", "detail", "sign", "tag", "no_tag")
_KEYS = {"id", "title", "per", "match", "wrong", "who", "do", "otherwise", "also_ports",
         "listen_only"}


class RepairRulesError(ValueError):
    """The table of the things to do is malformed; says where."""


@dataclass(frozen=True)
class Match:
    """One rule: every part that it has must fit."""
    parts: Tuple[Tuple[str, Tuple[str, ...]], ...]

    def fits(self, f: dict) -> bool:
        return all((name != "no_tag") == any(value in patterns or any(
            fnmatchcase(value, p) for p in patterns if "*" in p or "?" in p)
            for value in _values(f, name)) for name, patterns in self.parts)


def _values(f: dict, name: str) -> List[str]:
    if name in ("tag", "no_tag"):
        return [str(t) for t in f.get("tags") or ()]
    return [_signature(f) if name == "sign" else str(f.get(name) or "")]


@dataclass(frozen=True)
class Action:
    """One deed of a person."""
    id: str
    title: str
    per: str
    match: Tuple[Match, ...]
    wrong: str
    who: str
    do: Dict[str, Tuple[str, ...]] = field(hash=False)
    otherwise: Tuple[str, ...]
    also_ports: Tuple[int, ...] = ()
    listen_only: str = ""

    @property
    def usual_ports(self) -> Tuple[Tuple[int, str], ...]:
        """``also_ports`` with their protocol."""
        return tuple((p, "udp" if p in _UDP else "tcp") for p in self.also_ports)

    def steps(self, kind: str) -> Tuple[str, ...]:
        """What to do on this kind of device."""
        return self.do.get(sort_of(kind)) or self.do[ANY]


@dataclass(frozen=True)
class Rules:
    actions: Tuple[Action, ...]
    leave_out: Tuple[Tuple[str, Tuple[Match, ...]], ...]        # (reason, rules)
    same: Dict[str, str] = field(hash=False)                    # program -> its first name
    words: Dict[str, str] = field(hash=False)                   # service -> what it is for
    ports: Dict[str, Tuple[int, ...]] = field(hash=False)       # service -> where it usually is

    def action(self, key: str) -> Action:
        return next(a for a in self.actions if a.id == key)

    def why_left_out(self, f: dict) -> str:
        """Why a finding is no thing to do; "" when it is one."""
        kind = finding_class(f)
        if kind in ("notice", "change"):
            return "notes"
        if is_chain_finding(f):
            return "conclusions"
        if kind == "wireless" and not any(
                t == "own_network" or t.startswith(("asset:", "own_device:"))
                for t in _values(f, "tag")):
            return "neighbours"
        if any(m.fits(f) for _reason, rules in self.leave_out for m in rules):
            return "events"
        # A hole that real attackers use may have no score yet, and "info" as its severity.
        return "" if SEVERITY_RANK.get(str(f.get("severity")).lower(), 0) or _is_kev(f) \
            else "notes"

    def action_for(self, f: dict) -> Action:
        return next((a for a in self.actions if any(m.fits(f) for m in a.match)),
                    self.action(OTHER))

    def usual_ports(self, services: Iterable[dict]) -> Tuple[Tuple[int, str], ...]:
        """Where such services usually are as well. `services`: what recon said about them."""
        kinds = dict.fromkeys("http" if classify(s.get("port"), s.get("service") or "",
                                                 tunnel=s.get("tunnel") or "")[0]
                              else str(s.get("service") or "") for s in services)
        return tuple((p, "tcp") for kind in kinds for p in self.ports.get(kind, ()))

    def program(self, name: str) -> str:
        """"maker:product" of a CPE, under the one name that all its names stand for."""
        return self.same.get(name, name)


def sort_of(kind: str) -> str:
    return _SORTS.get(kind, ANY)


def updates_by_itself(kind: str) -> bool:
    """Is each program updated by itself on this kind of device? Elsewhere they all come with
    the software of the device, so one update ends the faults of all of them."""
    return sort_of(kind) == COMPUTERS


# --------------------------------------------------------------------------- #
# reading the table
# --------------------------------------------------------------------------- #
def _fail(where: str, what: str) -> None:
    raise RepairRulesError(f"repairs.yaml, {where}: {what}")


def _texts(value: Any, where: str) -> Tuple[str, ...]:
    """One text or a list of them, never empty."""
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(x, str) and x.strip() for x in items):
        _fail(where, "needs a text or a list of texts (one with a colon needs quotes)")
    return tuple(x.strip() for x in items)


def _known(raw: Any, allowed: Iterable[str], where: str) -> dict:
    if not isinstance(raw, dict):
        _fail(where, "needs keys and values")
    unknown = set(map(str, raw)) - set(allowed)
    if unknown:
        _fail(where, f"unknown: {', '.join(sorted(unknown))}")
    return raw


def _matches(raw: Any, where: str, may_be_empty: bool = False) -> Tuple[Match, ...]:
    if not isinstance(raw, list) or not (raw or may_be_empty):
        _fail(where, "match needs a list of rules")
    out = []
    for rule in raw:
        parts = _known(rule, _FIELDS, where)
        if not parts:
            _fail(where, "an empty rule would fit every finding")
        out.append(Match(tuple((str(k), _texts(v, f"{where}, {k}")) for k, v in parts.items())))
    return tuple(out)


def _ports(raw: Any, where: str) -> Tuple[int, ...]:
    ports = raw if isinstance(raw, list) else [raw]
    if not all(isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in ports):
        _fail(where, "needs port numbers")
    return tuple(ports)


def _action(raw: Any, seen: Iterable[str]) -> Action:
    name = str(raw.get("id") or "") if isinstance(raw, dict) else ""
    where = f"action {name or '?'}"
    _known(raw, _KEYS, where)
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or name in seen:
        _fail(where, "needs an id of its own (small letters, digits, _)")
    if raw.get("per") not in _PER:
        _fail(where, f"per is one of {', '.join(_PER)}")
    said = {k: _texts(raw.get(k), f"{where}, {k}")[0] for k in ("title", "wrong", "who")}
    for word in re.findall(r"{(.*?)}", said["title"]):
        if word != {"software": "software", "finding": "finding"}.get(raw["per"]):
            _fail(where, f"{{{word}}} in the title does not fit per: {raw['per']}")
    steps = _known(raw.get("do"), (COMPUTERS, NETWORK, PERSONAL, ANY), f"{where}, do")
    if ANY not in steps:
        _fail(where, "do needs steps under any")
    return Action(
        id=name, per=raw["per"], **said,
        match=_matches(raw.get("match"), where, may_be_empty=name == OTHER),
        do={k: _texts(v, f"{where}, do, {k}") for k, v in steps.items()},
        otherwise=_texts(raw.get("otherwise"), f"{where}, otherwise"),
        also_ports=_ports(raw.get("also_ports") or [], f"{where}, also_ports"),
        listen_only=_texts(raw["listen_only"], f"{where}, listen_only")[0]
        if "listen_only" in raw else "")


def parse(data: Any) -> Rules:
    """The table from its YAML data; :class:`RepairRulesError` when anything is wrong."""
    _known(data, ("leave_out", "software", "actions"), "the file")
    actions: List[Action] = []
    if not isinstance(data.get("actions"), list):
        _fail("the file", "actions needs a list")
    for raw in data["actions"]:
        actions.append(_action(raw, [a.id for a in actions]))
    if not actions or actions[-1].id != OTHER:
        _fail("the file", f"the last action must be {OTHER}, for what no rule knows")
    left = []
    for raw in data.get("leave_out") or ():
        _known(raw, ("reason", "match"), "leave_out")
        left.append((_texts(raw.get("reason"), "leave_out, reason")[0],
                     _matches(raw.get("match"), "leave_out")))
    software = _known(data.get("software") or {}, ("same", "words", "ports"), "software")
    same: Dict[str, str] = {}
    for names in software.get("same") or ():
        names = _texts(names, "software, same")
        if not len(names) == len(set(names)) > 1 or set(names) & set(same) \
                or not all(":" in n for n in names):
            _fail("software, same", f"needs lists of maker:product, each name once: {names}")
        same.update({n: names[0] for n in names})
    words, ports = (software.get(name) or {} for name in ("words", "ports"))
    for name, value in (("words", words), ("ports", ports)):
        if not isinstance(value, dict):
            _fail(f"software, {name}", "needs keys and values")
    return Rules(actions=tuple(actions), leave_out=tuple(left), same=same,
                 words={str(k): _texts(v, f"software, words, {k}")[0] for k, v in words.items()},
                 ports={str(k): _ports(v, f"software, ports, {k}") for k, v in ports.items()})


@lru_cache(maxsize=4)
def _load(path: str, _changed: int) -> Rules:
    try:
        return parse(yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_LOADER))
    except yaml.YAMLError as e:
        raise RepairRulesError(f"repairs.yaml cannot be read: {e}") from e


def load(path: Optional[Path] = None) -> Rules:
    """The table, read once per change of the file."""
    path = Path(path or FILE)
    return _load(str(path), path.stat().st_mtime_ns)


def is_conclusion(f: dict) -> bool:
    """Drawn from another finding about the same CVE, so it ends with that one."""
    return is_derived(f) and not is_chain_finding(f)
