# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scans that can be started, the networks they can look at, and how far the one that is
running now has got.

The texts and the order are the dashboard's: its five goals (core/goals.py), then the other
workflows of workflows.yaml. The progress comes from what every scan leaves behind while it
runs, whoever started it: its result file, saved after every step, and its lines in the log.
"""
from __future__ import annotations

import json
import logging
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Deque, Dict, Optional, Tuple

from core.device_match import device_count
from core.goals import GOALS, describe
from core.schema import workflow_title
from core.scope import this_network
from core.workflows import depth_for, load_workflows, steps_for
from dashboard.live import STAGE_LABELS
from display.actions import LISTENERS, reason
from display.facts import AIM_S, TITLES, Facts, Source
from display.model import Preset, Step
from reporting import risk

log = logging.getLogger("sentinel.panel.facts")

# The signs of the goals. Their names are facts.TITLES: a word that fits a row, where the
# dashboard has a sentence. What they do is said in the dashboard's words.
ICONS = {"assess": "shield", "watch": "eye", "wireless": "wifi", "quick": "radar",
         "everything": "bolt"}
SIGNS = {"radio_check": "broadcast", "roll_call": "list"}      # of the others, else "play"
HEARS = ("blue.passive_intel", "blue.ids_monitor")      # what they hear in scope is scanned

LOG_TAIL = 64 * 1024                        # as much of the log is read when it is opened
LINES = 12                                  # of it that are kept
LINE = 96                                   # letters of each


# --------------------------------------------------------------------------- #
# what can be started
# --------------------------------------------------------------------------- #
def read_presets(facts: Facts) -> dict:
    from dashboard import launcher          # here: they bring half of the engine along
    from core import registry
    config = facts.config
    facts.cache["scan.titles"] = {name: cls.manifest.display or cls.manifest.title
                                  for name, cls in registry.discover().items()}
    workflows, told = load_workflows(config), launcher.workflow_descriptions(config)

    def preset(key: str, title: str, text: str, icon: str, workflow: str, depth: str,
               goal: bool) -> Preset:
        steps = steps_for(config, workflow)
        needs = launcher.needs_target(config, workflow)
        where = "scan" if needs else "heard" if any(s in HEARS for s in steps) else \
            "traffic" if "blue.capture_tshark" in steps else ""
        if where == "heard" and config.scope:       # the settings name a network already
            where = "scope"
        return Preset(key, title, text, icon, workflow, depth, needs,
                      any(s in LISTENERS for s in steps), goal, where)

    goals = [g for g in GOALS.values() if g.workflow in workflows]
    out = [preset(g.key, TITLES.get(g.workflow, g.title), describe(g, config), ICONS.get(
        g.key, "radar"), g.workflow, g.profile, True) for g in goals]
    taken = {g.workflow for g in goals}
    out += [preset(name, workflow_title(name), told.get(name, ""), SIGNS.get(name, "play"), name,
                   depth_for(config, name), False)
            for name in workflows if name not in taken and steps_for(config, name)]
    return {"presets": tuple(out)}


def read_networks(facts: Facts) -> dict:
    """The one that a scan without a target takes comes first. As that one, they are only
    looked up anew when the network has changed, or after a while."""
    usual, now = facts.values("target").get("target", ""), facts.clock()
    here = (usual, facts.values("network"))
    seen = facts.cache.get("scan.networks")
    if seen is None or seen[0] != here or now - seen[1] >= AIM_S:
        found = tuple(dict.fromkeys(n for n in (usual, *this_network(facts.config)) if n))
        seen = facts.cache["scan.networks"] = (here, now, found)
    return {"networks": seen[2]}


# --------------------------------------------------------------------------- #
# the scan that is running
# --------------------------------------------------------------------------- #
def progress(facts: Facts, now: dict, since: Optional[datetime]) -> dict:
    """The fields of ``Running`` that tell how far it is. What cannot be read is left out: a
    file that is only just being written, or one from an older version, is no error."""
    out: dict = {}
    run_id = str(now.get("run_id") or "")
    try:
        saved = _saved(facts, run_id)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
        log.debug("the running scan's file cannot be read: %s", type(e).__name__)
        saved = {}
    rows = saved.pop("rows", {})
    planned = steps_for(facts.config, str(now.get("workflow") or ""))
    names = [*planned, *(name for name in rows if name not in planned)]
    if rows:
        out["steps"] = tuple(_step(facts, name, rows.get(name, {})) for name in names)
    try:
        tail = _tail(facts, run_id, since)
    except (OSError, ValueError) as e:
        log.debug("the log cannot be read: %s", type(e).__name__)
        return {**out, **saved}
    return {**out, **saved, "stage": tail.stage, "said": tuple(tail.said)}


def _saved(facts: Facts, run_id: str) -> dict:
    """What its result file holds. It is written after every step and grows to megabytes, so
    it is read again only when it is another one."""
    if not run_id or Path(run_id).name != run_id:
        return {}
    path = Path(facts.config.results_dir) / f"{run_id}.json"
    info = path.stat()
    key = (path.name, info.st_mtime_ns, info.st_size)
    seen = facts.cache.get("scan.saved")
    if seen is None or seen[0] != key:
        run = json.loads(path.read_bytes())
        rows = {str(r["module"]): r for r in (run.get("stats") or {}).get("steps") or ()}
        devices = int(device_count(run))
        done = any(r.get("status") == "ran" for r in rows.values())
        seen = facts.cache["scan.saved"] = (key, {
            "rows": rows, "severities": risk.severity_counts(run.get("findings")),
            "devices": devices if devices or done else None})
    return dict(seen[1])


STATUS = {"ran": "ran", "running": "running", "skipped": "skipped", "refused": "skipped",
          "error": "error"}


def _step(facts: Facts, name: str, row: dict) -> Step:
    status = STATUS.get(str(row.get("status")), "")
    took = sum(v for v in (row.get("seconds"), row.get("chain_seconds"))    # and its follow-ups
               if isinstance(v, (int, float))) if status in ("ran", "error") else None
    return Step(module_title(facts, name), status, None if took is None else round(took),
                "" if status == "ran" else reason(row.get("reason")))


def module_title(facts: Facts, name: str) -> str:
    """As the dashboard calls it. Until that has been read, its bare name in words."""
    known: Dict[str, str] = facts.cache.get("scan.titles", {})
    return known.get(name) or workflow_title(name.partition(".")[2])


# --- its lines in the log ------------------------------------------------------
_LINE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ \w+ +"
                   r"sentinel\.(?:run|orchestrator): (.*)")
_BEGIN = re.compile(r"run (\S+): workflow=")
_END = re.compile(r"run \S+ complete")
_NAME = re.compile(r"run \d\S+?:? ")          # the scan's file name says nothing here
_STEP = re.compile(r"step (\w+\.\w+)(?:: (running)| skipped: (.*))")
_BY = re.compile(r"([a-z_]+): (.*)")
_STAGE = re.compile(r"stage (\d+)\s*\W+\s*(.*)")
_PART = re.compile(r"\(part (\d+)/(\d+)\)")


@dataclass
class _Tail:
    """What the log has said about one scan, and how far it has been read."""
    run_id: str
    file: int = 0                               # its inode: a full log starts a new file
    at: int = 0
    module: str = ""                            # the step at work, without its role
    stage: str = ""
    said: Deque[str] = field(default_factory=lambda: deque(maxlen=LINES))


def _tail(facts: Facts, run_id: str, since: Optional[datetime]) -> _Tail:
    """Read what is new in the log. Everything else that Sentinel does is in there as well,
    so only the scan's own lines from its start on count."""
    path = Path(facts.config.root) / "data" / "logs" / "sentinel.log"
    tail = facts.cache.get("scan.tail")
    if tail is None or tail.run_id != run_id:
        tail = facts.cache["scan.tail"] = _Tail(run_id)
    info = path.stat()
    if (info.st_ino, info.st_size) == (tail.file, tail.at):
        return tail
    known = tail.at if info.st_ino == tail.file and tail.at <= info.st_size else 0
    start = max(known, info.st_size - LOG_TAIL)
    with path.open("rb") as f:
        f.seek(start)
        new = f.read(LOG_TAIL)
    end = new.rfind(b"\n") + 1                  # the last line may be only half there
    tail.file, tail.at = info.st_ino, start + end
    began = since.astimezone().replace(tzinfo=None) - timedelta(seconds=1) if since else None
    for line in new[:end].decode("utf-8", "replace").splitlines():
        found = _LINE.match(line)
        if found and (began is None or datetime.fromisoformat(found[1]) >= began):
            _hear(facts, tail, found[1][11:16], found[2].strip())
    return tail


def _hear(facts: Facts, tail: _Tail, time: str, message: str) -> None:
    """One line of the scan: what is it doing now, and what of it is worth reading?"""
    if _BEGIN.match(message):
        tail.said.clear()
        tail.stage = tail.module = ""
        return
    if _END.match(message):
        return
    step, by = _STEP.match(message), _BY.match(message)
    if step and step[2]:
        tail.module, tail.stage = step[1].partition(".")[2], ""
        words = f"Step: {module_title(facts, step[1])}"
    elif step:
        words = f"Skipped: {module_title(facts, step[1])}. {_sentence(reason(step[3]))}"
    elif by:
        own = tail.module.startswith(by[1])
        tail.stage = _stage(facts, own, by[1], by[2], tail.stage)
        words = _sentence(_plain(by[2])) if own else \
            f"{_sentence(by[1].replace('_', ' '))}: {_plain(by[2])}"
    else:
        words = _sentence(_plain(_NAME.sub("", message, count=1)))
    if not tail.said or tail.said[-1][6:] != _cut(words):       # each thing once in a row
        tail.said.append(f"{time} {_cut(words)}")


def _stage(facts: Facts, own: bool, by: str, message: str, before: str) -> str:
    """What is going on, in a few words. The scan of the ports tells its stages; a module that
    is not the present step is a check that follows up on what was found."""
    if by == "recon":
        found, part = _STAGE.match(message), _PART.search(message)
        if found and int(found[1]) in STAGE_LABELS:
            label = STAGE_LABELS[int(found[1])]
            return f"{label}, {part[1]} of {part[2]}" if part else label
        return STAGE_LABELS[1] if message.startswith("two-phase scan of ") else \
            "" if message.startswith("complete") else before
    name = next((n for n in facts.cache.get("scan.titles", {}) if n.endswith(f".{by}")), "")
    return before if own or not name else module_title(facts, name)


def _plain(message: str) -> str:
    """Without the number of the stage, and "3 hosts" for "3 host(s)"."""
    found = _STAGE.match(message)
    text = " ".join((found[2] if found else message).split())
    return re.sub(r"(\w)\((e?s)\)", r"\1\2", re.sub(r"\b1 ((?:\w+ )?\w+)\(e?s\)", r"1 \1", text))


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _cut(text: str) -> str:
    return text if len(text) <= LINE else f"{text[:LINE].rsplit(' ', 1)[0].rstrip(',;:')}…"


SOURCES = (
    Source("presets", read_presets, 300, 900, late=True, direct=True),
    Source("networks", read_networks, 5, 60, direct=True),
)
