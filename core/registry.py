# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Plugin registry + auto-discovery.

`@register` on a Module subclass adds it to the registry keyed by manifest name.
`discover()` walks the `plugins` package and imports every submodule, which
fires the decorators. One broken plugin file logs an error and is skipped; it
can never block the others or crash the CLI (`load_errors()` names it).

A module whose manifest says `enabled=False` stays known, so workflows and trigger
rules may go on naming it, but reports itself unavailable: no run uses it.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from typing import Dict, Tuple, Type

from core.module import Module

_REG: Dict[str, Type[Module]] = {}
log = logging.getLogger("sentinel.registry")

_DISCOVERED = False
_ERRORS: Dict[str, str] = {}               # plugin file -> why it could not be loaded


def _switched_off(self, ctx) -> Tuple[bool, str]:
    """Stands in for `is_available` of a module with ``enabled=False``."""
    return (False, "switched off (enabled=False in its manifest)")


def register(cls: Type[Module]) -> Type[Module]:
    """Class decorator: register a Module subclass by its manifest name."""
    manifest = getattr(cls, "manifest", None)
    if manifest is None:
        raise ValueError(f"{cls.__name__} has no manifest")
    if manifest.name in _REG and _REG[manifest.name] is not cls:
        raise ValueError(f"duplicate module name: {manifest.name}")
    if not manifest.enabled:
        cls.is_available = _switched_off
    _REG[manifest.name] = cls
    return cls


def _onerr(name: str) -> None:
    log.error("walk failed in %s", name)
    _ERRORS[name] = "the package could not be read"


def discover(force: bool = False) -> Dict[str, Type[Module]]:
    """Import every submodule of `plugins` so decorators register classes.

    Idempotent: runs the walk only once unless `force=True`.
    """
    global _DISCOVERED
    if _DISCOVERED and not force:
        return dict(_REG)
    import plugins  # local import so a syntax error here is contained

    for _, name, _ in pkgutil.walk_packages(plugins.__path__, "plugins.", onerror=_onerr):
        try:
            importlib.import_module(name)  # fires @register
            _ERRORS.pop(name, None)
        except Exception as e:  # noqa: BLE001 — one bad file can't block others
            log.error("plugin %s failed to load: %s", name, e)
            _ERRORS[name] = f"{type(e).__name__}: {e}"
    _DISCOVERED = True
    return dict(_REG)


def load_errors() -> Dict[str, str]:
    """The plugin files the last discovery could not load, and why."""
    return dict(_ERRORS)


def all_modules() -> Dict[str, Type[Module]]:
    return dict(_REG)


def by_category(category: str) -> Dict[str, Type[Module]]:
    return {k: v for k, v in _REG.items() if v.manifest.category == category}


def get(name: str):
    return _REG.get(name)
