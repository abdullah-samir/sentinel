# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Load workflow definitions from `workflows/workflows.yaml`.

A workflow is just data: a name mapping to an ordered list of module names
under `steps`. The list *is* the execution order.
"""
from __future__ import annotations

import copy
import logging
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from core.enrichment import resolve_options
from core.radio import ONLY_RADIO, STEPS

log = logging.getLogger("sentinel.workflows")

_parsed: Dict[Path, tuple] = {}         # path -> (version of the file, its workflows)


def workflows_path(config) -> Path:
    return config.root / "workflows" / "workflows.yaml"


def load_workflows(config) -> Dict[str, dict]:
    """Return the parsed workflows mapping. Empty dict if the file is missing
    or malformed (the caller reports a clean error). The file is read again only when it
    has changed: a dashboard page asks for it up to twenty times."""
    path = workflows_path(config)
    if not path.exists():
        log.error("workflows file not found: %s", path)
        return {}
    try:
        st = path.stat()
        version = (st.st_mtime_ns, st.st_size, st.st_ino)
        known = _parsed.get(path)
        if known and known[0] == version:
            return _for_config(config, copy.deepcopy(known[1]))
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as e:  # noqa: BLE001
        log.error("failed to parse %s: %s", path, e)
        return {}
    if not isinstance(data, dict):
        log.error("workflows.yaml must be a mapping of name -> {steps: [...]}")
        return {}
    _parsed[path] = (version, copy.deepcopy(data))
    return _for_config(config, data)


def _for_config(config, workflows: Dict[str, dict]) -> Dict[str, dict]:
    """The workflows as this installation has them. With SENTINEL_RADIO=0 they are the ones
    from before the radio features: without their steps, and without the workflows that are
    nothing but these. Everybody loads workflows here, so launcher, panel, plan, schedule and
    run agree. ``workflows`` is a copy that may be changed."""
    on = getattr(config, "radio_enabled", True) is not False
    for name, wf in list(workflows.items()):
        if not on and name in ONLY_RADIO:
            del workflows[name]
        elif isinstance(wf, dict):
            before = wf.pop("without_radio", None)
            if not on:
                if before:
                    wf["description"] = before
                if isinstance(wf.get("steps"), list):
                    wf["steps"] = [s for s in wf["steps"] if s not in STEPS]
    return workflows


def steps_for(config, workflow: str) -> List[str]:
    """Return the ordered step list for `workflow`, or [] if undefined."""
    wf = load_workflows(config).get(workflow)
    if not wf or "steps" not in wf:
        return []
    steps = wf["steps"]
    return list(steps) if isinstance(steps, list) else []


def profile_for(config, workflow: str) -> str:
    """Return the enrichment profile a workflow declares (v4), or "" if none.
    :func:`depth_for` is what a run gets."""
    wf = load_workflows(config).get(workflow)
    if not isinstance(wf, dict):
        return ""
    prof = wf.get("profile", "")
    return str(prof) if prof else ""


def depth_for(config, workflow: str, chosen: Optional[str] = None) -> str:
    """The depth of a run of `workflow`, whoever starts it (scan page, schedule, command
    line, front panel): the one `chosen` for it, else the workflow's own, else
    SENTINEL_PROFILE, else the default. Always one of core.enrichment.PROFILES."""
    return resolve_options(profile=str(chosen or ""),
                           workflow_profile=profile_for(config, workflow),
                           config=config).profile
