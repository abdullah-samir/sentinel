# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The local nuclei templates for single CVEs: finding them, and judging what a match of
one would prove. Reads YAML files only; nothing is run and no network is touched.

Many CVE templates just read the version a service reports and compare it with the
affected range. blue.vuln_match has done that already, and for a distribution's package
it settles nothing: the fix arrives without a new version number. A match of such a
template must never count as a verification. Whether it is one follows from how nuclei
reports:

  * every step (request block) whose matchers match prints a result, unless all of them
    are marked ``internal``. A version check in an internal step only decides whether the
    exploit step is sent at all, which is harmless. A version check that reports by itself
    is enough to make the template match, even beside a real exploit step;
  * within a step, ``and`` lets the strongest check decide, ``or`` (the default) the
    weakest.

A version check is recognised by what it looks at: anything called "...version"
(``compare_versions``, ``contains(version, ...)``, ``part: version``) or a literal version
in the text it searches for ("Apache Tomcat/9.0.", "10.3.6.0"). A template its author
tagged ``passive`` or version-detect is taken at its word.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

import yaml

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)      # the C one is 10x faster
_CVE_IN_NAME = re.compile(r"cve-\d{4}-\d{4,}", re.IGNORECASE)

_WEB_STEPS = {"http", "requests"}
_REMOTE_STEPS = _WEB_STEPS | {"tcp", "network", "javascript", "ssl", "websocket"}
_LOCAL_STEPS = {"code", "headless", "file", "workflows"}     # run code or a browser HERE
# nuclei skips these unless told otherwise; the template cache carries the real list.
_IGNORED_TAGS = {"dos", "local", "fuzz", "bruteforce"}
_VERSION_TAGS = {"passive", "version-detect", "vd"}
# Tagged passive because it exploits nothing, but decisive all the same: the Terrapin
# check reads the algorithms the SSH server offers, and a patched package changes those.
_DECISIVE_THOUGH_PASSIVE = {"CVE-2023-48795"}

# What one check of a template can show, weakest first.
_VERSION, _RESPONSE, _EFFECT = 0, 1, 2
# Effects only the flaw itself can have: a call-back to an outside server, or a delay.
_EFFECT_RE = re.compile(r"interactsh_|\bduration(?:_\d+)?\b")
_STRING_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
# Dotted numbers that are no product version.
_NO_VERSION_RE = re.compile(r"(?:0177|127|0)\.0\.0\.[01]|169\.254\.169\.254"
                            r"|HTTP/\d\.\S+|jsonrpc\W+2\.0", re.IGNORECASE)
_VERSION_TEXT_RE = re.compile(
    r"[\w\s:=/>\"'()|\[\]^?+*.,~-]{0,40}?"       # at most a short label: "Apache Tomcat/",
    r"\d+\.[\d(\[]"                               # then 8.5, 8.(1|2) or 5.[0-2],
    r"(?!.*(?:\s|[a-z]{3})).*",                   # and no more text behind the number
    re.IGNORECASE | re.DOTALL)


@dataclass(frozen=True)
class Template:
    path: str
    id: str                                # as written in the file, any case
    tags: FrozenSet[str] = frozenset()
    web: bool = True                       # takes a URL (else host:port)
    usable: bool = True                    # can be run from here against a service
    proves: bool = True                    # a match shows more than a reported version
    callback: bool = False                 # can only match when an outside server is called


# --------------------------------------------------------------------------- #
# finding and reading the files
# --------------------------------------------------------------------------- #
def template_index(root: Path) -> Dict[str, List[Path]]:
    """CVE id (upper case) -> its template files. Looked up by file name in any case:
    template sets have used both CVE-2021-1234.yaml and cve-2021-1234.yaml, and
    nuclei's own id filter would have to load all ~15,000 templates every time."""
    index: Dict[str, List[Path]] = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            m = _CVE_IN_NAME.search(name)
            if m and name.lower().endswith((".yaml", ".yml")):
                index.setdefault(m.group(0).upper(), []).append(Path(folder) / name)
    return index


def nuclei_ignores(root: Path) -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """(tags, files) nuclei itself refuses to run: a template on that list would exit
    without a match and look like a negative result."""
    try:
        data = yaml.safe_load((root / ".nuclei-ignore").read_text(encoding="utf-8")) or {}
        return (frozenset(_IGNORED_TAGS | {str(t).lower() for t in data.get("tags") or []}),
                frozenset(str(f) for f in data.get("files") or []))
    except Exception:  # noqa: BLE001 — absent or unreadable list
        return frozenset(_IGNORED_TAGS), frozenset()


def read_template(path: Path, root: Path, ignores) -> Optional[Template]:
    """What a verifier needs to know about a template file; None if unreadable."""
    try:
        doc = yaml.load(path.read_text(encoding="utf-8", errors="replace"), Loader=_LOADER)
    except (OSError, ValueError, yaml.YAMLError):
        return None
    if not isinstance(doc, dict):
        return None
    ignored_tags, ignored_files = ignores
    tid, info = str(doc.get("id") or path.stem), doc.get("info")
    tags = info.get("tags") or "" if isinstance(info, dict) else ""
    tagset = frozenset(str(t).strip().lower()
                       for t in (tags if isinstance(tags, list) else str(tags).split(",")))
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.name
    sections = set(doc)
    reporting = [step for name in sorted(sections & _REMOTE_STEPS)
                 for step in _items(doc[name]) if _reports(step)]
    usable = bool(reporting) and not sections & _LOCAL_STEPS \
        and not tagset & (ignored_tags | {"dast"}) and rel not in ignored_files \
        and doc.get("self-contained") is not True    # talks to a fixed host, not the target
    proves = tid.upper() in _DECISIVE_THOUGH_PASSIVE or (
        not tagset & _VERSION_TAGS and all(_step_shows(s) != _VERSION for s in reporting))
    return Template(path=str(path), id=tid, tags=tagset, web=bool(sections & _WEB_STEPS),
                    usable=usable, proves=proves,
                    callback=bool(reporting) and all(map(_step_needs_callback, reporting)))


# --------------------------------------------------------------------------- #
# what does a match prove?
# --------------------------------------------------------------------------- #
def _items(value) -> list:
    return value if isinstance(value, list) else [] if value in (None, "") else [value]


def _checks(step) -> List[dict]:
    """What makes a step report: its matchers or, without any, whatever it extracts."""
    if not isinstance(step, dict):
        return []
    return [c for c in _items(step.get("matchers")) or _items(step.get("extractors"))
            if isinstance(c, dict)]


def _reports(step) -> bool:
    return any(not c.get("internal") for c in _checks(step))


def _together(shown: List[int], every: bool) -> int:
    """What several checks show together. Where every one has to hold, an effect settles
    it; ordinary page content beside a version check does not (that is the product's
    name). Where any one is enough, the weakest decides."""
    if not shown:
        return _RESPONSE
    if not every:
        return min(shown)
    return _EFFECT if _EFFECT in shown else _VERSION if _VERSION in shown else _RESPONSE


def _step_shows(step: dict) -> int:
    checks = _checks(step)
    if not _items(step.get("matchers")):
        return _together([_check_shows(c) for c in checks if not c.get("internal")], False)
    return _together([_check_shows(c) for c in checks],
                     _norm(step.get("matchers-condition")) == "and")


def _check_shows(check: dict) -> int:
    """What one matcher (or extractor) shows."""
    part, shown = _norm(check.get("part")), []
    for expression in map(str, _items(check.get("dsl"))):
        code = _STRING_RE.sub("''", expression)              # the names, without the texts
        version = "version" in code.lower() or any(
            _names_version(s[1:-1]) for s in _STRING_RE.findall(expression))
        effect = _EFFECT_RE.search(code)
        shown.append(_VERSION if version and (not effect or "||" in code)
                     else _EFFECT if effect else _RESPONSE)
    for text in _items(check.get("words")) + _items(check.get("regex")):
        shown.append(_EFFECT if _EFFECT_RE.search(part)
                     else _VERSION if "version" in part or _names_version(text)
                     else _RESPONSE)
    return _together(shown, _norm(check.get("condition")) == "and")


def _step_needs_callback(step: dict) -> bool:
    """True when the step cannot report unless the target contacted nuclei's public
    call-back server, which Sentinel never uses."""
    needs = [_check_needs_callback(c) for c in _checks(step)]
    every = _norm(step.get("matchers-condition")) == "and" and bool(_items(step.get("matchers")))
    return bool(needs) and (any(needs) if every else all(needs))


def _check_needs_callback(check: dict) -> bool:
    if check.get("negative"):
        return False                                   # "no call-back arrived" always holds
    if _norm(check.get("part")).startswith("interactsh_"):
        return True
    needs = ["interactsh_" in code and "||" not in code for code in (
        _STRING_RE.sub("''", str(e)) for e in _items(check.get("dsl")))]
    return bool(needs) and (any(needs) if _norm(check.get("condition")) == "and" else all(needs))


def _names_version(text) -> bool:
    """Is this search text (plain or a regex) a version, maybe behind a product name?"""
    plain = _NO_VERSION_RE.sub("", str(text).replace("\\", "")).strip()
    return bool(_VERSION_TEXT_RE.fullmatch(plain))


def _norm(value) -> str:
    return str(value or "").strip().lower()
