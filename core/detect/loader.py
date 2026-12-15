# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Load + validate detection templates from a directory (Scan Engine v2, P2).

Templates are read recursively in sorted-filename order (deterministic), parsed
and compiled via :func:`core.detect.schema.parse_template`, and checked for
duplicate ids. Any malformed template — unknown protocol/matcher, missing
matchers, duplicate id, bad regex — raises :class:`TemplateError` at LOAD time so
it can never crash a run. A missing/empty directory yields an empty list.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

import yaml

from core.detect.schema import Template, TemplateError, parse_template

log = logging.getLogger("sentinel.detect.loader")

_SUFFIXES = (".yaml", ".yml")


def templates_dir(config) -> Path:
    name = (getattr(config, "detect_templates_dir", "") or "detections").strip()
    p = Path(name)
    return p if p.is_absolute() else config.root / p


def load_templates(path, *, strict: bool = True) -> List[Template]:
    """Load every ``*.yaml`` template under ``path`` (recursively, sorted).

    With ``strict`` (the default, used by tests/CI) a malformed template or a
    duplicate id raises :class:`TemplateError` — fail loud. With ``strict=False``
    (production, via :func:`load_from_config`) a bad file is logged and SKIPPED so
    one broken template can't disable all detection. Missing directory -> []."""
    root = Path(path)
    if not root.exists() or not root.is_dir():
        return []
    files = sorted(p for p in root.rglob("*")
                   if p.is_file() and p.suffix.lower() in _SUFFIXES)
    templates: List[Template] = []
    seen: dict = {}
    for fp in files:
        rel = str(fp.relative_to(root))
        try:
            try:
                data = yaml.safe_load(fp.read_text(encoding="utf-8"))
            except Exception as e:  # noqa: BLE001 — surface a clean load error
                raise TemplateError(f"{rel}: failed to parse YAML: {e}")
            if data in (None, "", {}, []):
                continue                             # empty file: skip, not an error
            tmpl = parse_template(data, source=rel)
            if tmpl.id in seen:
                raise TemplateError(
                    f"duplicate template id {tmpl.id!r} in {rel} and {seen[tmpl.id]}")
        except TemplateError:
            if strict:
                raise
            log.error("detect: skipping bad template %s", rel)
            continue
        seen[tmpl.id] = rel
        templates.append(tmpl)
    log.debug("detect: loaded %d template(s) from %s", len(templates), root)
    return templates


def load_from_config(config) -> List[Template]:
    # Production: one broken user-added template must not disable ALL detection.
    return load_templates(templates_dir(config), strict=False)
