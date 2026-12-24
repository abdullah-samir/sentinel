# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The installed tools: their versions, and whether there are newer ones.

:func:`overview` is what the Health page and `sentinel tools` show. It only reads notes, and has
the versions read again (in the background, for a page) when a program file or the list of
installed packages has changed. It never goes online: that is :func:`check`, which runs as a job
(core/updates.py) when somebody asks for it and once a day with the daily update. The list of
the tools itself is core/tool_list.py; updating them is core/tool_update.py.

What is noted lies in ``data/state/updates``: ``versions.json`` (what is installed),
``newest.json`` (the last good answer of every source, with its day) and ``apt`` (the package
lists, about 25 MB). All of it can be deleted; it is made anew.

Every host-dependent primitive is a module-level function or constant so tests replace it.
"""
from __future__ import annotations

import logging
import os
import platform
import re
import subprocess
import sys
import threading
import zlib
from datetime import datetime, timezone
from pathlib import Path
from shutil import which
from typing import Dict, Iterable, List, Optional, Tuple

from core import updates
from core.projectdiscovery import find_tool
from core.schema import utcnow_iso
from core.state import make_folder
from core.tool_list import GROUPS, TOOLS, Tool

log = logging.getLogger("sentinel.tools")

DPKG = Path("/var/lib/dpkg")
DKMS = Path("/var/lib/dkms")
_ASK_S = 10                               # seconds a program may take to say its version
_APT_S = 600                              # ... and apt to fetch the package lists
# Nothing about the owner or this device: only what the request is for.
USER_AGENT = "tool-update-check/1.0"
GITHUB = "https://api.github.com/repos/{repo}/releases/latest"
APT, HUB, LAB = "apt", "github", "gitlab"
SOURCES = {APT: "the package sources of the system", HUB: "GitHub", LAB: "GitLab (Exploit-DB)"}
# Packages whose update means another kernel or other firmware.
_KERNEL = re.compile(r"(linux-(image|headers|base|modules|kbuild)|raspi-firmware|firmware-|"
                     r"bluez-firmware|rpi-eeprom|raspberrypi-(kernel|bootloader))")
REPAIR = "unfinished.json"                # {checkout: the commit it is being brought to}
SYSTEM_COMMAND = "sudo apt update && sudo apt full-upgrade"


# --------------------------------------------------------------------------- #
# asking programs
# --------------------------------------------------------------------------- #
def _ask(argv: List[str], timeout: float = _ASK_S) -> str:
    """What a program prints, "" when it cannot be asked. Never raises."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace",
                              timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.SubprocessError) as e:
        log.debug("%s: %s", argv[0], e)
        return ""
    return re.sub(r"\x1b\[[0-9;]*m", "", done.stdout or "")


def installed_packages() -> Dict[str, dict]:
    """``{package: {version, status, source}}`` of everything dpkg knows; {} without dpkg."""
    said = _ask(["dpkg-query", "-W", "-f",
                 "${Package}\\t${Version}\\t${db:Status-Status}\\t${source:Package}\\n"], 30)
    found = {}
    for line in said.splitlines():
        cols = line.split("\t")
        if len(cols) == 4 and cols[2] not in ("not-installed", "config-files"):
            found[cols[0]] = {"version": cols[1], "status": cols[2], "source": cols[3]}
    return found


# --------------------------------------------------------------------------- #
# versions
# --------------------------------------------------------------------------- #
def _order(char: str) -> int:
    if not char:
        return 0
    return -1 if char == "~" else ord(char) if char.isalpha() else ord(char) + 256


def _part_newer(a: str, b: str) -> int:
    """dpkg's comparison of two upstream versions or revisions: 1, 0 or -1."""
    while a or b:
        words = [re.match(r"\D*", x)[0] for x in (a, b)]
        for i in range(max(map(len, words))):
            x, y = (_order(w[i:i + 1]) for w in words)
            if x != y:
                return 1 if x > y else -1
        a, b = a[len(words[0]):], b[len(words[1]):]
        numbers = [re.match(r"\d*", x)[0] for x in (a, b)]
        x, y = (int(n or 0) for n in numbers)
        if x != y:
            return 1 if x > y else -1
        a, b = a[len(numbers[0]):], b[len(numbers[1]):]
    return 0


def newer(a: str, b: str) -> bool:
    """Is ``a`` a later version than ``b``? By dpkg's rules, which also order plain numbers with
    dots."""
    def split(version: str) -> Tuple[int, str, str]:
        epoch, _, rest = version.partition(":") if ":" in version else ("", "", version)
        upstream, _, revision = rest.rpartition("-")
        return int(epoch) if epoch.isdigit() else 0, upstream or revision, \
            revision if upstream else ""
    (e1, u1, r1), (e2, u2, r2) = split(a), split(b)
    return ((e1 > e2) - (e1 < e2) or _part_newer(u1, u2) or _part_newer(r1, r2)) > 0


def short(version: str) -> str:
    """A package's version as its makers write it: '1:7.0.10-1+deb13u4' -> '7.0.10'."""
    text = re.sub(r"^\d+:", "", version)
    text = re.sub(r"-\d[\w.+~]*$", "", text)
    return re.sub(r"\+(?:dfsg|ds|git|really).*$", "", text) or version


def _stat_key(*paths) -> str:
    """Changes whenever one of these files is replaced or written."""
    out = []
    for path in paths:
        try:
            st = os.stat(path)
            out.append(f"{st.st_ino}.{st.st_size}.{st.st_mtime_ns}")
        except OSError:
            out.append("-")
    return " ".join(out)


def checkout(config) -> Optional[Path]:
    """The folder of the Exploit-DB repository, or None."""
    folder = (getattr(config, "exploitdb_path", "") or "").strip()
    if not folder:
        program = which((getattr(config, "searchsploit_path", "") or "searchsploit").strip()
                        or "searchsploit")
        folder = os.path.dirname(os.path.realpath(program)) if program else ""
    path = Path(os.path.realpath(folder)) if folder else None
    return path if path is not None and (path / ".git").is_dir() else None


def _where(config, tool: Tool) -> str:
    """The file that a version is read from; "" when it is not there."""
    if tool.kind == "release":
        return which(find_tool(config, tool.name)[0] or "/nowhere") or ""
    if tool.file:
        path = Path(tool.file).expanduser()
        return str(path) if path.is_file() else ""
    return (which(tool.ask[0]) or "") if tool.ask else ""


def _key(config, tool: Tool) -> str:
    """What the version of this tool depends on. Cheap: a page asks for it every time."""
    entry = f"{zlib.crc32(repr(tool).encode()):x}"
    if tool.packages:
        return f"{entry} {_stat_key(DPKG / 'status')}"
    if tool.kind == "git":
        folder = checkout(config)
        git = folder / ".git" if folder else Path("/nowhere")
        return f"{entry} {folder} " + _stat_key(
            git / "HEAD", git / "index", git / "packed-refs", git / "refs" / "heads" / "main",
            updates.folder(config) / REPAIR)
    if tool.dkms:
        return f"{entry} {platform.release()} {_stat_key(DKMS / tool.dkms)}"
    path = _where(config, tool)
    return f"{entry} {path} {_stat_key(path) if path else ''}"


def _found(version: str = "", full: str = "", state: str = "ok", note: str = "") -> dict:
    """``state``: ok, missing, or damaged (it is there and does not work)."""
    return {"version": version, "full": full or version, "state": state, "note": note}


def _part_of(tool: Tool, package: str, now: dict) -> bool:
    """Is this installed package updated together with the tool?"""
    return package in tool.packages or any(
        now["source"] == s or s.endswith("*") and now["source"].startswith(s[:-1])
        for s in tool.sources)


def _from_packages(tool: Tool, packages: Dict[str, dict]) -> dict:
    name = next((p for p in tool.packages if p in packages), "")
    if not name:
        command = next((c for c in tool.commands if which(c)), "")
        return _found(state="ok", note="It was not installed from the system's packages, so its "
                                       "version is not known here.") if command else \
            _found(state="missing")
    half = [p for p, now in packages.items() if now["status"] != "installed"
            and _part_of(tool, p, now)]
    full = packages[name]["version"]
    return {**_found(short(full), full, "damaged" if half else "ok",
                     "Its installation was cut short. An update finishes it." if half else ""),
            "package": name}


def git(folder, *argv, timeout: float = 60) -> Tuple[int, str]:
    """Run git in a checkout: ``(status, what it said)``. It never asks for anything, and runs
    nothing that lies in the checkout."""
    try:
        done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c",
                               "core.fsmonitor=false", "-c", "gc.autoDetach=false",
                               "-C", str(folder), *argv],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace",
                              timeout=timeout, check=False,
                              env={**os.environ, "LC_ALL": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)
    return done.returncode, (done.stdout or "").strip()


def utc(stamp: str) -> str:
    """An ISO time of any zone as 2026-12-04T08:46:09Z, "" when it is none."""
    try:
        at = datetime.fromisoformat(stamp.strip())
    except ValueError:
        return ""
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if at.tzinfo else ""


def _from_checkout(config, tool: Tool) -> dict:
    folder = checkout(config)
    if folder is None:
        there = which((getattr(config, "searchsploit_path", "") or "searchsploit").strip()
                      or "searchsploit")
        return _found(note="It is not a checkout of its repository, so its version is not known "
                           "here.") if there else _found(state="missing")
    at = utc(git(folder, "log", "-1", "--format=%cI")[1])
    if not at:
        return _found(state="damaged", note="Its folder is there, but git cannot read it.")
    if str(folder) in updates.read_json(updates.folder(config) / REPAIR):
        return _found(at[:10], at, "damaged",
                      "Its last update was cut short. An update finishes it.")
    return _found(at[:10], at)


def _from_dkms(tool: Tool) -> dict:
    try:
        versions = sorted(p.name for p in (DKMS / tool.dkms).iterdir()
                          if p.is_dir() and not p.name.startswith("kernel-"))
    except OSError:
        versions = []
    if not versions:
        return _found(state="missing")
    kernel = platform.release()
    built = any((DKMS / tool.dkms / v / kernel).is_dir() for v in versions)
    return _found(versions[-1].partition("~")[0], versions[-1], "ok" if built else "damaged",
                  "" if built else "It is not built for the kernel that runs now.")


def version_in(tool: Tool, said: str) -> str:
    """The version in what a program or a file says, "" when there is none."""
    found = re.search(tool.pattern, said)
    return found[1].rstrip(".") if found else ""


def _from_answer(config, tool: Tool) -> dict:
    path = _where(config, tool)
    if not path:
        return _found(state="missing")
    if tool.file:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                said = f.read(200_000)
        except OSError:
            said = ""
    else:
        said = _ask([path, *(tool.ask if tool.kind == "release" else tool.ask[1:])])
    version = version_in(tool, said)
    return _found(version) if version else \
        _found(state="damaged", note="It is there, but does not say its version.")


def _read(config, tool: Tool, packages: Dict[str, dict]) -> dict:
    if tool.packages:
        return _from_packages(tool, packages)
    if tool.kind == "git":
        return _from_checkout(config, tool)
    return _from_dkms(tool) if tool.dkms else _from_answer(config, tool)


# --- the notes about them ---------------------------------------------------
_reading = threading.Lock()               # one thread of this process at a time
_unsaved: Dict[str, dict] = {}            # the notes that could not be written (a full disk)
_reader: Optional[threading.Thread] = None


def _known(config) -> dict:
    path = updates.folder(config) / "versions.json"
    known = _unsaved.get(str(path)) or updates.read_json(path)
    return known if isinstance(known.get("tools"), dict) else {"tools": {}}


def _system_key(config) -> str:
    return _stat_key(DPKG / "status", updates.folder(config) / "newest.json")


def _libraries_key() -> str:
    return _stat_key(*[p for p in sys.path if p.endswith("site-packages")])


def _stale(config, known: dict) -> List[Tool]:
    return [t for t in TOOLS if (known["tools"].get(t.name) or {}).get("key") != _key(config, t)]


def read_versions(config) -> dict:
    """Read again what has changed since the last time, and note it. Takes seconds at most."""
    with _reading:
        known = _known(config)
        stale, system, libraries = _stale(config, known), _system_key(config), _libraries_key()
        waiting = known.get("system_key") != system
        if not stale and not waiting and known.get("libraries_key") == libraries:
            return known
        packages = installed_packages() if waiting or any(t.packages for t in stale) else {}
        for tool in stale:
            key = _key(config, tool)                   # before reading: a change after it counts
            known["tools"][tool.name] = {"key": key, **_read(config, tool, packages)}
        known["tools"] = {t.name: known["tools"][t.name] for t in TOOLS}
        if waiting:
            known.update(system_key=system, waiting=_waiting(config, known, packages))
        if known.get("libraries_key") != libraries:
            known.update(libraries_key=libraries, libraries=_libraries())
        path = updates.folder(config) / "versions.json"
        if updates.write_json(path, known):
            _unsaved.pop(str(path), None)
        else:
            _unsaved[str(path)] = known
        return known


def _is_newer(newest: dict, tool: Tool, have: dict) -> bool:
    """Is what the sources offer (newest.json) later than what is installed?"""
    offer = (newest.get("tools") or {}).get(tool.name) or {}
    mine, theirs = str(have.get("full") or ""), str(offer.get("full") or "")
    if not mine or not theirs or offer.get("package", "") != have.get("package", ""):
        return False                                   # or it is about another series
    return theirs > mine if tool.kind == "git" else newer(theirs, mine)


def _libraries() -> List[dict]:
    """The Python packages of this installation, by name."""
    from importlib.metadata import distributions
    found = {}
    for one in distributions():
        name = one.metadata["Name"] if one.metadata else None
        if name:
            found.setdefault(name.lower(), {"name": name, "version": one.version or ""})
    return [found[name] for name in sorted(found)]


def _waiting(config, known: dict, packages: Dict[str, dict]) -> List[str]:
    """The packages of the system that have an update, without those of a tool that shows its
    own."""
    newest = updates.read_json(updates.folder(config) / "newest.json")
    shown = set()
    for tool in TOOLS:
        if tool.packages and _is_newer(newest, tool, known["tools"].get(tool.name) or {}):
            shown |= {p for p, now in packages.items() if _part_of(tool, p, now)}
    return sorted(name for name, version in (newest.get("packages") or {}).items()
                  if name in packages and name not in shown
                  and newer(str(version), packages[name]["version"]))


# --------------------------------------------------------------------------- #
# asking the internet for newer ones
# --------------------------------------------------------------------------- #
class Unreachable(RuntimeError):
    """A source gave no usable answer; the text says why, in plain words."""


def shown(argv: List[str], timeout: float, env: Optional[dict] = None) -> Tuple[int, str]:
    """Run a program and print what it says while it says it. ``(status, all of it)``."""
    said = []
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace",
                          env={**os.environ, "LC_ALL": "C.UTF-8", **(env or {})}) as child:
        ends = threading.Timer(timeout, child.kill)
        ends.start()
        try:
            for line in child.stdout:
                said.append(line)
                print("  " + line.rstrip())
            code = child.wait()
        except BaseException:
            child.kill()
            raise
        finally:
            ends.cancel()
    return code, "".join(said)


def why_unreachable(e: Exception) -> str:
    """The reason a request failed, for somebody who does not know the library's words."""
    import httpx
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        if code in (403, 429):
            return "it answers no more questions from this address for now; try again in an hour"
        return "it does not know this address any more" if code in (404, 410) else \
            f"it reports an error ({code})"
    if isinstance(e, httpx.TimeoutException):
        return "it did not answer in time"
    if isinstance(e, httpx.TransportError):
        return "it cannot be reached; perhaps there is no internet"
    return str(e) or type(e).__name__


def fetch(url: str) -> dict:
    """A JSON object from one of the official addresses. Raises Unreachable."""
    import json
    from core.vuln.sync import fetch_http
    try:
        found = json.loads(fetch_http(url, timeout=30.0, attempts=2, headers={
            "User-Agent": USER_AGENT, "Accept": "application/json"}))
    except Exception as e:  # noqa: BLE001 - no internet, a refused request, a login page
        raise Unreachable(why_unreachable(e) if not isinstance(e, ValueError)
                          else "its answer cannot be read") from e
    if not isinstance(found, dict):
        raise Unreachable("its answer cannot be read")
    return found


def latest_release(tool: Tool) -> dict:
    """The newest release of a GitHub project: ``{version, assets: {name: {url, size}}}``."""
    said = fetch(GITHUB.format(repo=tool.repo))
    version = re.fullmatch(r"[vV]?(\d[\w.]*)", str(said.get("tag_name") or ""))
    if version is None:
        raise Unreachable("its answer names no version")
    return {"version": version[1],
            "assets": {str(a.get("name")): {"url": str(a.get("browser_download_url") or ""),
                                            "size": int(a.get("size") or 0)}
                       for a in said.get("assets") or [] if isinstance(a, dict)}}


def latest_commit(tool: Tool) -> dict:
    """The newest commit of a repository: ``{id, at}``."""
    said = fetch(tool.api)
    commit, at = str(said.get("id") or ""), utc(str(said.get("committed_date") or ""))
    if not re.fullmatch(r"[0-9a-f]{40,64}", commit) or not at:
        raise Unreachable("its answer names no commit")
    return {"id": commit, "at": at}


# --- the package sources ----------------------------------------------------
def _apt_options(config) -> List[str]:
    """apt as an ordinary user, with lists of its own: the system's stay as they are. Only the
    lists of packages, compressed, for this kind of processor; and no other cache."""
    own = updates.folder(config) / "apt"
    for part in ("lists/partial", "cache/archives/partial"):
        make_folder(own / part)
    arch = _ask(["dpkg", "--print-architecture"]).strip()
    options = {"Dir::State::lists": own / "lists", "Dir::State::status": DPKG / "status",
               "Dir::Cache": own / "cache", "Dir::Cache::pkgcache": "",
               "Dir::Cache::srcpkgcache": "", "Acquire::Languages": "none",
               "Acquire::GzipIndexes": "true", "Acquire::PDiffs": "false",
               # Without internet the answer shall not take minutes; tomorrow is another day.
               "Acquire::Retries": "0", "Acquire::http::Timeout": "15",
               "Acquire::https::Timeout": "15"}
    if re.fullmatch(r"[a-z0-9-]+", arch):
        options["APT::Architectures"] = arch
    return [word for name, value in options.items() for word in ("-o", f"{name}={value}")]


_FAILED = re.compile(r"^[WE]: .*(?:Failed to fetch|GPG error|is not signed|Release file)")


def failed_sources(said: str) -> List[str]:
    """The addresses that apt could not use, from what `apt-get update` printed."""
    return sorted({url for line in said.splitlines() if _FAILED.match(line)
                   for url in re.findall(r"https?://[^\s'\"]+", line)})


def parse_policy(said: str) -> Dict[str, dict]:
    """`apt-cache policy` as ``{package: {installed, candidate, origins}}``."""
    found: Dict[str, dict] = {}
    now: dict = {}
    for line in said.splitlines():
        if line and not line[0].isspace():
            now = found.setdefault(line.strip().rstrip(":"),
                                   {"installed": "", "candidate": "", "origins": set()})
            continue
        named = re.match(r"\s+(Installed|Candidate): (\S+)$", line)
        origin = re.match(r"\s+-?\d+ (https?://\S+) ", line)
        if named:
            now[named[1].lower()] = "" if named[2] == "(none)" else named[2]
        elif origin:
            now["origins"].add(origin[1].rstrip("/") + "/")
    return found


def _check_apt(config, known: dict, newest: dict) -> str:
    """Ask the package sources. Returns which of them did not answer, "" when all did. What only
    those know keeps its last good answer. Raises Unreachable when none answers."""
    if which("apt-get") is None:
        raise Unreachable("this system has no apt")
    options, now = _apt_options(config), utcnow_iso()
    code, said = shown(["apt-get", "-q", *options, "update"], _APT_S)
    failed = failed_sources(said)
    if code and not failed:
        last = [line[3:] for line in said.splitlines() if line.startswith("E: ")]
        raise Unreachable((last or ["it was cut short"])[-1][:200])
    packages = installed_packages()
    series = [t.series for t in TOOLS if t.series]
    policy = parse_policy(_ask(["apt-cache", *options, "policy", *packages, *series], 120))

    def fresh(name: str) -> bool:
        origins = policy.get(name, {}).get("origins") or ()
        return bool(origins) and not any(url.startswith(o) for url in failed for o in origins)

    if not any(map(fresh, packages)):
        raise Unreachable("none of them can be reached; perhaps there is no internet" if failed
                          else "they name no packages")
    for tool in TOOLS:
        name = (known["tools"].get(tool.name) or {}).get("package", "")
        if not name or not fresh(name) or not policy[name]["candidate"]:
            continue
        full = policy[name]["candidate"]
        newest["tools"][tool.name] = {"version": short(full), "full": full, "at": now,
                                      "package": name}
        after = policy.get(tool.series, {}).get("candidate", "") if tool.series else ""
        if after and newer(short(after), short(full)):
            newest["tools"][tool.name]["series"] = short(after)
    newest["packages"] = {name: now_["candidate"] for name, now_ in policy.items()
                          if name in packages and now_["candidate"]
                          and newer(now_["candidate"], packages[name]["version"])}
    newest["packages_at"] = now
    hosts = sorted({url.split("/")[2] for url in failed})
    return f"no answer from {', '.join(hosts)}" if hosts else ""


def _check_projects(known: dict, newest: dict, tools: Iterable[Tool], source: str) -> str:
    """Ask one website about these tools, as _check_apt."""
    failed = []
    for tool in tools:
        if (known["tools"].get(tool.name) or {}).get("state", "missing") == "missing":
            continue
        try:
            if tool.kind == "git":
                full = latest_commit(tool)["at"]
                version = full[:10]
            else:
                full = version = latest_release(tool)["version"]
        except Unreachable as e:
            failed.append(f"{tool.title}: {e}")
            print(f"  {tool.title}: no answer ({e})")
            if "cannot be reached" in str(e) or "no more questions" in str(e):
                raise                                  # nor would it answer for the others
            continue
        newest["tools"][tool.name] = {"version": version, "full": full, "at": utcnow_iso()}
        print(f"  {tool.title}: {version}")
    return "; ".join(failed)


def check(config) -> Tuple[bool, str]:
    """Ask every source for the newest versions, print what happens, and note the answers.
    Installs nothing. ``(did all of them answer, a sentence about it)``. A source that does not
    answer keeps its last good answer. To be called inside updates.job()."""
    known = read_versions(config)
    path = updates.folder(config) / "newest.json"
    newest = updates.read_json(path)
    for part in ("tools", "sources"):
        if not isinstance(newest.get(part), dict):
            newest[part] = {}
    steps = (
        (APT, lambda: _check_apt(config, known, newest)),
        (HUB, lambda: _check_projects(known, newest, [t for t in TOOLS if t.repo], HUB)),
        (LAB, lambda: _check_projects(known, newest, [t for t in TOOLS if t.kind == "git"], LAB)))
    silent, dead = [], 0
    for source, ask in steps:
        print(f"Asking {SOURCES[source]} ...")
        before = newest["sources"].get(source) or {}
        try:
            why = ask()
        except Unreachable as e:
            why, dead = str(e), dead + 1
            print(f"  no answer: {why}")
        good = before.get("at", "") if why else utcnow_iso()
        if why:
            silent.append(SOURCES[source])
        newest["sources"][source] = {"at": good, "why": why}
        newest["checked_at"] = utcnow_iso()
        updates.write_json(path, newest)               # so that a check that is cut short counts
    read_versions(config)
    waiting, by_hand = len(with_update(config)), len(with_update(config, by_hand=True))
    found = " ".join(filter(None, (
        f"{waiting} tool{' has' if waiting == 1 else 's have'} an update." if waiting else
        "" if by_hand else "Every tool is up to date.",
        f"There is a newer version of {by_hand} that {'is' if by_hand == 1 else 'are'} updated "
        "by hand." if by_hand else "")))
    if not silent:
        return True, found
    if dead == len(steps):
        return False, "No source could be reached. What was known before still stands."
    return False, f"{found} Not every source answered: {', '.join(silent)}."


def with_update(config, *, by_hand: bool = False) -> List[Tool]:
    """The tools that have an update, as far as it is known; or those that have one and are
    updated by hand."""
    known, newest = _known(config), updates.read_json(updates.folder(config) / "newest.json")
    return [t for t in TOOLS if (t.kind == "manual") == by_hand
            and _is_newer(newest, t, known["tools"].get(t.name) or {})]


def damaged(config) -> List[Tool]:
    """The tools that are there and do not work, and that an update may repair."""
    known = _known(config)["tools"]
    return [t for t in TOOLS if t.kind != "manual"
            and (known.get(t.name) or {}).get("state") == "damaged"]


# --------------------------------------------------------------------------- #
# for a page
# --------------------------------------------------------------------------- #
_LABELS = {"current": ("up to date", "ok"), "update": ("update available", "warn"),
           "damaged": ("damaged", "warn"), "missing": ("not installed", "warn"),
           "unchecked": ("not checked yet", ""), "manual": ("updated by hand", "")}


def _needed_by(tool: Tool) -> List[str]:
    """The names of the modules that use this tool."""
    from core import registry
    registry.discover()
    found = {name: m for name, m in registry.all_modules().items()
             if name in tool.used_by or set(m.manifest.requires_tools) & set(tool.commands)}
    return [m.manifest.display or m.manifest.title for _name, m in sorted(found.items())]


def _row(config, tool: Tool, have: dict, newest: dict, allowed: updates.Permission) -> dict:
    offer = (newest.get("tools") or {}).get(tool.name) or {}
    if offer.get("package", "") != have.get("package", ""):
        offer = {}
    later = _is_newer(newest, tool, have)
    known = bool(have.get("full"))
    state = "missing" if have["state"] == "missing" else "damaged" if have["state"] == "damaged" \
        else "manual" if tool.kind == "manual" or not known else "update" if later \
        else "current" if offer else "unchecked"
    installed, latest = have["version"], str(offer.get("version") or "")
    if later and installed == latest:                  # only the packaging differs: show that
        installed, latest = (re.sub(r"^\d+:", "", v) for v in (have["full"], offer["full"]))
    why_not = ""
    wanted = state == "update" or state == "damaged" and tool.kind != "manual"
    if wanted and tool.kind == "apt" and not allowed.ready:
        why_not = allowed.why
    elif wanted and tool.kind != "apt":
        at = checkout(config) if tool.kind == "git" else \
            Path(os.path.realpath(_where(config, tool))).parent
        if at is None or not os.access(at, os.W_OK):
            why_not = "Its folder does not belong to the user that Sentinel runs as."
    notes = [have.get("note") or ""]
    if offer.get("series") and newer(str(offer["series"]), have["version"]):
        notes.append(f"There is a newer series, {offer['series']}, as another package; changing "
                     "to it is done by hand.")
    if tool.kind == "manual" and state != "missing":
        notes.append(tool.by_hand)
    if wanted and tool.kind == "apt" and tool.service:
        notes.append(f"If {tool.title} is running, it is restarted.")
    label, level = _LABELS[state]
    return {"name": tool.name, "title": tool.title, "purpose": tool.purpose, "group": tool.group,
            "kind": tool.kind, "installed": installed, "installed_full": have["full"],
            "newest": latest, "newest_full": str(offer.get("full") or ""),
            "newest_at": str(offer.get("at") or ""), "newer": later, "state": state,
            "label": label, "level": "warn" if state == "manual" and later else level,
            "can_update": wanted and not why_not, "why_not": why_not,
            "note": " ".join(filter(None, notes)), "command": tool.command if later else "",
            "needed_by": _needed_by(tool) if state in ("missing", "damaged") else []}


def _read_in_background(config) -> bool:
    """Have everything that is out of date read again by a thread. True while one is at it."""
    global _reader
    if _reader is not None and _reader.is_alive():
        return True

    def read() -> None:
        try:
            updates.permission()
            read_versions(config)
        except Exception as e:  # noqa: BLE001 - the page then shows what was known before
            log.warning("the versions of the tools could not be read: %s", e)
    _reader = threading.Thread(target=read, name="tool-versions", daemon=True)
    _reader.start()
    return True


def overview(config, *, wait: bool = False) -> dict:
    """Everything the Health page shows about the tools; see "Updating the tools" in
    deploy/README.md for what a reader sees. Never goes online and starts no program itself:
    what has changed is read again by a thread, and until then ``reading`` is True and the old
    values are shown. ``wait``: read it first, for the command line."""
    known = read_versions(config) if wait else _known(config)
    allowed = updates.permission(ask=wait)
    reading = not wait and bool(
        allowed.ready is None or updates.permission_is_old() or _stale(config, known)
        or known.get("system_key") != _system_key(config)
        or known.get("libraries_key") != _libraries_key()) and _read_in_background(config)
    newest = updates.read_json(updates.folder(config) / "newest.json")
    rows = [_row(config, tool, known["tools"][tool.name], newest, allowed)
            for tool in TOOLS if tool.name in known["tools"]]
    # A tool that nothing here needs is only listed when it is there.
    rows = [r for r in rows if r["state"] != "missing" or r["group"] == "scan"]
    sources = newest.get("sources") if isinstance(newest.get("sources"), dict) else {}
    waiting = known.get("waiting") or []
    kernel = [name for name in waiting if _KERNEL.match(name)]
    return {
        "groups": [{"key": key, "title": title, "tools": [r for r in rows if r["group"] == key]}
                   for key, title in GROUPS],
        "updates": sum(r["state"] == "update" for r in rows),
        "can_update": [r["name"] for r in rows if r["can_update"]],
        "checked_at": str(newest.get("checked_at") or ""),
        "problems": [{"source": SOURCES[key], "why": str(sources[key].get("why")),
                      "last_good": str(sources[key].get("at") or "")}
                     for key in SOURCES if (sources.get(key) or {}).get("why")],
        "system": {"known": bool(newest.get("packages_at")), "waiting": len(waiting),
                   "kernel": len(kernel), "names": waiting,
                   "checked_at": str(newest.get("packages_at") or ""),
                   "command": SYSTEM_COMMAND},
        "libraries": known.get("libraries") or [],
        "permission": {"ready": allowed.ready, "why": allowed.why},
        "reading": reading,
        "refusal": updates.refusal(config, "update"),
        "jobs": {"update": updates.view(config, "update"), "check": updates.view(config, "check")},
    }
