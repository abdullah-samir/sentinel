# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A small, well-tested version comparator (no `packaging` dependency).

Scope: compare software versions the way CPE applicability ranges need —
honoring versionStartIncluding/Excluding and versionEndIncluding/Excluding and
exact matches. Deliberately conservative: when a scheme is genuinely ambiguous
or unparseable, callers prefer SKIPPING over a false positive (see match.py),
so this module reports parse success/failure honestly rather than guessing.

Ordering at one position, lowest first (enough for real CVE/CPE data, not a full
PEP 440 clone):

  pre-release    1.0-dev < 1.0-alpha < 1.0-beta < 1.0-M1 < 1.0-rc1
  the release    1.0 (== 1.0.0; "1.0-final" and "1.0k-fips" are 1.0 and 1.0k)
  post-release   1.0a (OpenSSL letter), 1.0p1 / 1.0-patch1 (OpenSSH, sudo, ntp),
                 1.0-sp1, 1.0u2
  next number    1.0.1

A letter glued to a number with no digits after it (1.0.1f, 1.3.5b) is a letter
RELEASE; "a"/"b" followed by digits (1.0b2) is an alpha/beta. An optional leading
"epoch:" is compared first. Distribution packaging ("9.2p1 Debian 2+deb12u3",
"8.0.35-0ubuntu0.22.04.1", "1.1.1k-7.el8") is dropped: it says who built the
software, not which upstream version it is.

Version TEXT that names a range or a guess ("3.X - 4.X", "9.4.1 - 9.4.4", "5.4 or
later") or carries a placeholder ("9.4.z-SNAPSHOT") is not a version: it parses as
not-ok.

Services often say less than their full version: Apache with ``ServerTokens Minor`` and
CUPS send "2.4", nmap knows some Samba servers as "4". Such a version is compared as far
as it goes: 2.4 is before 2.6.1 and not before 2.2.34, but against 2.4.52 the answer is
"undecidable", never "2.4.0".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import takewhile
from typing import List, Optional, Tuple

# Ranks of the pieces a version is made of (see the module docstring).
_PRE, _END, _POST, _NUM = 0, 1, 2, 3
_END_PIECE = (_END, 0, 0)

# Pre-release words rank below a bare release (1.0-rc1 < 1.0), in this order.
_PRE_WORDS = {"dev": 0, "snapshot": 0, "nightly": 0, "alpha": 1, "beta": 2,
              "milestone": 3, "preview": 3, "pre": 3, "rc": 4, "cr": 4}
# Words that do not change which version it is (1.0.2k-fips IS 1.0.2k).
_NEUTRAL_WORDS = {"final", "ga", "release", "stable", "lts", "esv", "fips", "portable"}
# Spellings of the same post-release marker. "p" is what OpenSSH/sudo/ntp print;
# NVD writes it in the CPE update field as "p1" or "patch1".
_POST_WORDS = {"p": "p", "pl": "p", "patch": "p", "patchlevel": "p",
               "sp": "sp", "update": "u", "u": "u", "hotfix": "hf", "hf": "hf",
               "post": "post", "rev": "r", "r": "r", "build": "build"}

_UNSET = ("", "*", "-", "unknown", "none", "n/a", "any")
_EPOCH_RE = re.compile(r"^(\d+):")
_LEAD_RE = re.compile(r"^(?:version|ver|v)[\s.]*(?=\d)")
# "3.X - 4.X", "9.4.1 - 9.4.4", "5.4.0 or later", "< 2.0": a range or a guess. The
# placeholder in "2.4.x" and "9.4.z-SNAPSHOT" stands alone: 0.9.8x is a real release.
_VAGUE_RE = re.compile(r"\b(?:or|to|and|through|between|later|earlier|newer|older)\b"
                       r"|\s[-–]\s|[<>|]|(?:^|\.)[xzn*](?![a-z0-9])")
# "5.5.5-10.3.39-MariaDB": MariaDB announces a fake MySQL 5.5.5 in front of its own.
_MARIADB_RE = re.compile(r"^5\.5\.5-(?=\d+\.\d+\.\d+.*mariadb)")
# A distribution's package revision glued to the upstream version.
_DISTRO_REV_RE = re.compile(
    r"[-_~]\d[\d.]*[~.+]?"
    r"(?:ubuntu|deb\d|bpo|rpt|raspbian|el\d|fc\d|amzn|mga\d|lp\d|suse|centos|rhel).*$")
_PIECE_RE = re.compile(r"([._\-~]*)(\d+|[a-z]+)")
_NUMBER_RE = re.compile(r"([._\-]?)(\d+)")        # the 1 in rc1 / rc.1 / patch-1
_MAX_DIGITS = 18                                  # longer runs are hashes, not numbers


@dataclass
class Version:
    epoch: int = 0
    parts: List[Tuple] = field(default_factory=list)   # (rank, key, number)
    raw: str = ""
    ok: bool = True
    release_len: int = 0                 # leading numeric components as written ("4" -> 1)
    tail: str = ""                       # what could not be ordered ("mariadb-0")


def is_vague(text) -> bool:
    """Does this version text name a range or a guess rather than one version?"""
    return bool(_VAGUE_RE.search(str(text or "").strip().lower()))


def clean_version(text) -> str:
    """The upstream version in a -sV/banner version string, without distribution
    packaging or build metadata: '9.2p1 Debian 2+deb12u3' -> '9.2p1'. '' when the
    text is empty, a range, or carries no version."""
    s = ("" if text is None else str(text)).strip().lower()
    if s in _UNSET or is_vague(s):
        return ""
    s = _LEAD_RE.sub("", _EPOCH_RE.sub("", s))
    s = s.split()[0] if s.split() else ""
    s = _DISTRO_REV_RE.sub("", _MARIADB_RE.sub("", s))
    s = s.partition("+")[0].strip("()[],;._-~")
    return s if s[:1].isdigit() else ""


def with_update(version: str, update: str) -> str:
    """Fold a CPE update field into the version, in the form software prints it:
    ('7.4', 'p1') -> '7.4p1', ('1.9.5', 'patch2') -> '1.9.5p2', ('2.0', 'rc1') ->
    '2.0-rc1'. '*', '-' and '' leave the version unchanged."""
    v, u = (version or "").strip(), (update or "").strip().lower()
    if not v or u in _UNSET:
        return v
    m = re.match(r"^(?:p|pl|patch|patchlevel)[_\-.]?(\d+)$", u)
    return f"{v}p{m.group(1)}" if m else f"{v}-{u}"


def _strip_zeros(parts: List[Tuple]) -> None:
    """1.0.0 == 1.0, also in front of a suffix (1.0.0-rc1 == 1.0-rc1)."""
    while parts and parts[-1] == (_NUM, 0, 0):
        parts.pop()


def _word_piece(word: str, glued: bool, body: str, end: int):
    """(piece, position after it) for one alphabetic run, or None when the word has
    no defined order. ``glued`` = it directly follows a number (1.0b, not 1.0-b)."""
    m = _NUMBER_RE.match(body, end)
    number, after = None, end
    # A long word may be separated from its number (rc.1, patch-2); a single letter
    # only owns digits written directly after it (1.0.1a-2 is 1.0.1a, revision 2).
    if m and len(m.group(2)) <= _MAX_DIGITS and (not m.group(1) or len(word) > 1):
        number, after = int(m.group(2)), m.end()
    if word in _PRE_WORDS:
        return (_PRE, _PRE_WORDS[word], number or 0), after
    if word in ("a", "b") and (number is not None or not glued):
        return (_PRE, _PRE_WORDS["alpha" if word == "a" else "beta"], number or 0), after
    if word == "m" and not glued and number is not None:
        return (_PRE, _PRE_WORDS["milestone"], number), after
    if word in _POST_WORDS and number is not None:
        return (_POST, _POST_WORDS[word], number), after
    if glued and len(word) <= 2:                  # 1.0.1f, 0.9.8zg, 6.5.18m2
        if m and not m.group(1) and number is not None:
            return (_POST, word, number), after
        return (_POST, word, 0), end
    return None


@lru_cache(maxsize=16384)
def _parse(raw: str) -> Version:
    body = clean_version(raw)
    if not body:
        return Version(raw=raw, ok=False)
    m = _EPOCH_RE.match(raw)
    version = Version(epoch=int(m.group(1)) if m and len(m.group(1)) <= _MAX_DIGITS else 0,
                      raw=raw)
    parts = version.parts
    pos, in_release = 0, True
    while pos < len(body):
        m = _PIECE_RE.match(body, pos)
        if not m:
            break                                 # "(", "/", ...: not ordered
        sep, tok = m.group(1), m.group(2)
        if tok.isdigit():
            if len(tok) > _MAX_DIGITS:
                break
            parts.append((_NUM, int(tok), 0))
            version.release_len += in_release
            pos = m.end()
            continue
        in_release = False
        if tok in _NEUTRAL_WORDS:
            pos = m.end()
            continue
        found = _word_piece(tok, not sep, body, m.end())
        if found is None:
            break                                 # an unknown word: not ordered
        _strip_zeros(parts)
        parts.append(found[0])
        pos = found[1]
    version.tail = body[pos:].strip("._-~")
    version.ok = version.release_len > 0
    _strip_zeros(parts)
    return version


def parse_version(s) -> Version:
    """Parse a version string. ``ok=False`` means there is no single version in it
    (empty, a wildcard, no leading number, or a range/guess such as '3.X - 4.X') —
    callers then skip rather than risk a false match. Results are shared: treat
    them as read-only."""
    return _parse(("" if s is None else str(s)).strip().lower())


def _is_letters(piece: Tuple) -> bool:
    return piece[0] == _POST and piece[2] == 0 and len(piece[1]) <= 2


def _compare(a: Version, b: Version) -> Tuple[int, bool]:
    """(-1|0|1, certain). ``certain`` is False when the first difference is between
    two markers with no defined order (7.0-sp1 vs 7.0-hf2), or lies only in the part
    that could not be parsed."""
    if a.epoch != b.epoch:
        return (1 if a.epoch > b.epoch else -1, True)
    for i in range(max(len(a.parts), len(b.parts))):
        pa = a.parts[i] if i < len(a.parts) else _END_PIECE
        pb = b.parts[i] if i < len(b.parts) else _END_PIECE
        if pa == pb:
            continue
        sure = (pa[0] != _POST or pb[0] != _POST or pa[1] == pb[1]
                or (_is_letters(pa) and _is_letters(pb)))
        return (1 if pa > pb else -1, sure)
    return (0, not (a.tail and b.tail and a.tail != b.tail))


def compare(a: Version, b: Version) -> int:
    """Three-way compare two parsed Versions (both assumed ok)."""
    return _compare(a, b)[0]


def _patch_level(v: Version) -> int:
    """The patch level a version ends in (7.4p1 -> 1), 0 when it has none. CPE keeps it
    in a separate UPDATE field, so NVD mostly speaks about the version without it."""
    return v.parts[-1][2] if v.parts and v.parts[-1][:2] == (_POST, "p") else 0


def _without_patch(v: Version) -> Version:
    return Version(epoch=v.epoch, parts=v.parts[:-1], raw=v.raw,
                   release_len=v.release_len, tail=v.tail)


def release_of(v: Version) -> Tuple[int, ...]:
    """The leading numbers as they were written: '10.0-rc1' -> (10, 0)."""
    numbers = [n for _, n, _ in takewhile(lambda p: p[0] == _NUM, v.parts)][:v.release_len]
    return tuple(numbers + [0] * (v.release_len - len(numbers)))


def is_beginning_of(v: Version, other: Version) -> bool:
    """Is ``v`` ('4', '2.4') all that was reported of something ``other`` spells out
    ('2.4.52')? Then 2.4.52 may be older or newer than what is really running. Three
    numbers or a suffix (7.4p1) are taken as complete."""
    short = (v.ok and len(v.parts) <= v.release_len <= 2 and not v.tail
             and all(p[0] == _NUM for p in v.parts))
    return (short and v.release_len < other.release_len and v.epoch == other.epoch
            and release_of(other)[:v.release_len] == release_of(v))


def _cmp_bound(v: Version, bound, equal_counts: bool) -> Optional[int]:
    """Compare a concrete version with a range bound; None when undecidable.
    ``equal_counts``: whether the version IS the bound makes the difference (an
    inclusive end, an exclusive start).

    A bound without a patch level is compared without it: OpenSSH 7.4p1 IS version 7.4
    (update p1), so it is inside "up to and including 7.4" and outside "before 7.4".
    A LATER patch level may be the very fix, so 3.7.1p2 against "up to and including
    3.7.1" is undecidable. So is 2.4 against 2.4.52; it is certainly not before 2.4.0."""
    b = parse_version(bound)
    if not b.ok or (is_beginning_of(v, b) and (equal_counts or len(b.parts) > len(v.parts))):
        return None
    level = 0 if _patch_level(b) else _patch_level(v)
    result, sure = _compare(_without_patch(v) if level else v, b)
    if result == 0 and level > 1 and equal_counts:
        return None
    if result == 0 and b.tail and b.tail != v.tail:
        return None                               # "12.2(33)sxi4" beyond the 12.2
    return result if sure else None


def _is_exact(v: Version, exact, update) -> Optional[bool]:
    b = parse_version(exact)
    if not b.ok or is_beginning_of(v, b):
        return None
    if b.tail and b.tail != v.tail:               # "2.0_enterprise": may be 2.0, not 3.1
        padded = release_of(v) + (0,) * b.release_len
        return None if padded[:b.release_len] == release_of(b) else False
    level = 0 if _patch_level(b) or update == "-" else _patch_level(v)
    same = _compare(_without_patch(v) if level else v, b)[0] == 0
    return None if same and level > 1 else same   # 7.4 covers 7.4p1; 7.4p2 may be fixed


def in_range(version, *, start=None, start_incl=False, end=None, end_incl=False,
             exact=None, exact_update="") -> Optional[bool]:
    """Is ``version`` within a CPE applicability range?

    Returns True/False, or ``None`` when the comparison cannot be made safely
    (unparseable version or bound, or a version cut short: '2.4' against 2.4.52) so the
    caller can skip rather than guess. ``exact`` (a concrete CPE version that is not
    '*') requires an equality match; ``exact_update`` is its CPE update field when that
    was not folded into it: '-' means "without any patch level", anything else "not
    stated". Bounds use versionStart/EndIncluding/Excluding semantics.
    """
    v = parse_version(version)
    if not v.ok:
        return None

    if exact not in (None, "", "*", "-"):
        return _is_exact(v, exact, exact_update)

    # With no bounds and no exact, a bare vulnerable CPE (product-wide) matches. A
    # bound that rules the version OUT decides alone, even if the other one is
    # unusable; a version is only ever IN when every bound could be checked.
    undecided = False
    if start not in (None, "", "*"):
        c = _cmp_bound(v, start, equal_counts=not start_incl)
        if c is None:
            undecided = True
        elif c < 0 or (c == 0 and not start_incl):
            return False
    if end not in (None, "", "*"):
        c = _cmp_bound(v, end, equal_counts=end_incl)
        if c is None:
            undecided = True
        elif c > 0 or (c == 0 and not end_incl):
            return False
    return None if undecided else True
