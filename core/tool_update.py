# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Replacing the tools with newer ones, in the three ways core/tool_list.py names. Runs inside
the one update job (core/updates.py), so never beside a scan or another update.

Whatever goes wrong, a tool that worked before works afterwards:

* ``release``: the download lies on the same disk, is compared with the published checksum and
  has to say its version before it takes the old file's place, in one step; and once more after
  that, else the old file comes back.
* ``git``: only a checkout without changes of its own is moved forward, and back again when it
  does not work.
* ``apt``: done by root's own program (deploy/sentinel-tool-update), if the owner has installed
  it; this only asks systemd for it and reads along.
"""
from __future__ import annotations

import hashlib
import logging
import os
import platform
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from core import tools, updates
from core.projectdiscovery import find_tool
from core.schema import utcnow_iso
from core.tool_list import BY_NAME, TOOLS, Tool

log = logging.getLogger("sentinel.tools")

WORK = ".sentinel-update"               # beside the tool: the same disk, and nothing else in it
_ARCH = {"aarch64": "arm64", "x86_64": "amd64", "armv7l": "arm", "armv6l": "arm", "i686": "386"}
_MAX_PROGRAM = 1_000_000_000
_DOWNLOAD_S = _GIT_S = 1800
# What a git that was killed, or lost its power, leaves in .git; the next one stops at it.
_LOCKS = ("index.lock", "HEAD.lock", "shallow.lock", "refs/heads/main.lock")
CHECK_COUNTS_S = 24 * 3600              # "all" looks for updates first when the last look is older


class NotDone(Exception):
    """Nothing was changed, for a reason that is not a failure (a sentence)."""


class Failed(Exception):
    """The update did not work; the tool is as it was (a sentence)."""


# --------------------------------------------------------------------------- #
# release: one program file from GitHub
# --------------------------------------------------------------------------- #
def _program(config, tool: Tool) -> Path:
    found, why = find_tool(config, tool.name)
    path = shutil.which(found) if found else None
    if path is None:
        raise NotDone(f"It is not installed: {why}.")
    return Path(os.path.realpath(path))


def download(url: str, into: Path, size: int) -> str:
    """Fetch a file of known size; returns its SHA-256."""
    import httpx
    digest, got, told = hashlib.sha256(), 0, 0
    ends = time.monotonic() + _DOWNLOAD_S
    try:
        with httpx.stream("GET", url, follow_redirects=True, timeout=60.0,
                          headers={"User-Agent": tools.USER_AGENT}) as answer:
            answer.raise_for_status()
            with open(into, "wb") as out:
                # In parts as they come: while a slow server is gathering a larger one, nobody
                # would look at the clock.
                for part in answer.iter_bytes():
                    if time.monotonic() > ends:
                        raise Failed("The download took longer than half an hour, so it was given "
                                     "up.")
                    got += len(part)
                    if got > size:
                        raise Failed("The download is larger than announced, so it was not used.")
                    digest.update(part)
                    out.write(part)
                    if size > 1_000_000 and got * 4 // size > told:
                        told = got * 4 // size
                        print(f"  {got / 1e6:.1f} of {size / 1e6:.1f} MB")
    except httpx.HTTPError as e:
        raise Failed(f"The download failed: {tools.why_unreachable(e)}.") from e
    if got != size:
        raise Failed("The download is not complete, so it was not used.")
    return digest.hexdigest()


def _asset(tool: Tool, release: dict, name: str) -> dict:
    found = release["assets"].get(name)
    if not found or not found["size"] or not found["url"].startswith(
            f"https://github.com/{tool.repo}/releases/download/"):
        raise Failed(f"The release {release['version']} has no file {name}.")
    return found


def _says(tool: Tool, program: Path) -> str:
    return tools.version_in(tool, tools._ask([str(program), *tool.ask], 60) or "")


def _clear(work: Path) -> None:
    if work.is_dir() and not work.is_symlink():
        shutil.rmtree(work, ignore_errors=True)


def tidy(config) -> None:
    """Remove what an update that was cut short has left beside the tools."""
    for tool in TOOLS:
        if tool.kind == "release":
            try:
                _clear(_program(config, tool).parent / WORK)
            except NotDone:
                continue


def update_release(config, tool: Tool) -> str:
    """Returns the version it has now."""
    program = _program(config, tool)
    if not os.access(program.parent, os.W_OK):
        raise NotDone("Its folder does not belong to the user that Sentinel runs as.")
    try:
        release = tools.latest_release(tool)
    except tools.Unreachable as e:
        raise Failed(f"GitHub gave no answer: {e}.") from e
    version, have = release["version"], _says(tool, program)
    if have and not tools.newer(version, have):
        return have
    arch = _ARCH.get(platform.machine(), platform.machine())
    name = f"{tool.name}_{version}_linux_{arch}.zip"
    packed = _asset(tool, release, name)
    sums = _asset(tool, release, f"{tool.name}_{version}_checksums.txt")
    if shutil.disk_usage(program.parent).free < updates.MIN_FREE + 5 * packed["size"]:
        raise NotDone("The disk is too full for it.")
    work = program.parent / WORK
    _clear(work)
    try:
        work.mkdir(mode=0o700)
        download(sums["url"], work / "checksums", sums["size"])
        listed = dict(reversed(line.split()) for line in (work / "checksums").read_text(
            encoding="utf-8", errors="replace").splitlines() if len(line.split()) == 2)
        print(f"Fetching {name} ...")
        if download(packed["url"], work / "packed", packed["size"]) != listed.get(name, "").lower():
            raise Failed("The download does not match its published checksum, so it was not used.")
        print("  the checksum is right")
        new = work / tool.name
        _unpack(work / "packed", tool.name, new)
        (work / "packed").unlink()
        os.chmod(new, stat.S_IMODE(program.stat().st_mode) | stat.S_IRWXU)
        if _says(tool, new) != version:
            raise Failed("The new version does not say its version on this Pi, so the old one "
                         "stays.")
        os.link(program, work / "old")
        os.replace(new, program)
        if _says(tool, program) != version:
            os.replace(work / "old", program)
            raise Failed("The new version did not answer in its place, so the old one is back.")
    except OSError as e:
        raise Failed(f"It could not be put in place: {e.strerror or e}.") from e
    finally:
        _clear(work)
    return version


def _unpack(archive: Path, member: str, into: Path) -> None:
    """Only the program itself, by its exact name."""
    try:
        with zipfile.ZipFile(archive) as z:
            info = z.getinfo(member)
            if stat.S_ISLNK(info.external_attr >> 16) or info.file_size > _MAX_PROGRAM:
                raise Failed("The download does not hold what was expected.")
            with z.open(info) as src, open(into, "xb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
                out.flush()
                os.fsync(out.fileno())
    except (zipfile.BadZipFile, KeyError, EOFError, NotImplementedError, RuntimeError) as e:
        raise Failed("The download does not hold what was expected.") from e


# --------------------------------------------------------------------------- #
# git: a checkout
# --------------------------------------------------------------------------- #
def update_git(config, tool: Tool) -> str:
    """Returns the day of the commit it has now."""
    folder = tools.checkout(config)
    if folder is None:
        raise NotDone("It is not a checkout of its repository.")
    if not os.access(folder / ".git", os.W_OK):
        raise NotDone("Its folder does not belong to the user that Sentinel runs as.")

    def git(*argv, what: str, timeout: float = 600) -> str:
        code, said = tools.git(folder, *argv, timeout=timeout)
        if code:
            raise Failed(f"{what}: {(said.splitlines() or ['git gave no reason'])[-1][:200]}")
        return said

    notes = updates.folder(config) / tools.REPAIR

    def begun() -> dict:
        return updates.read_json(notes)

    def ended() -> None:
        updates.write_json(notes, {k: v for k, v in begun().items() if k != str(folder)})

    def put_back(commit: str, other: str) -> None:
        """All files as in ``commit``, when some may already be those of ``other``. The files
        that only ``other`` has are unknown to git until it reads their list; it would leave
        them, and refuse the next update because they are in the way."""
        tools.git(folder, "read-tree", other, timeout=600)
        git("reset", "--hard", "-q", commit, what="Its files could not be put right")

    cut_short = str(folder) in begun()
    for name in _LOCKS:                            # nobody else works here: see updates.job
        left = folder / ".git" / name
        if left.exists() and (cut_short or time.time() - left.stat().st_mtime > 3600):
            left.unlink(missing_ok=True)
    if cut_short:                                  # its files are half old, half new
        print("The last update was cut short; its files are put right first.")
        put_back("HEAD", str(begun()[str(folder)]))
        ended()
    if git("status", "--porcelain", "--untracked-files=no", what="git cannot read its folder"):
        raise NotDone("Files in it were changed by hand, and an update would overwrite them. To "
                      f"see them: git -C {folder} status")
    for left in (folder / ".git" / "objects" / "pack").glob("tmp_pack_*"):
        if time.time() - left.stat().st_mtime > 3600:      # of a download that was cut short
            left.unlink(missing_ok=True)
    old = git("rev-parse", "HEAD", what="git cannot read its folder")
    print(f"Fetching from {tool.url} ...")
    git("fetch", "-q", "--no-tags", "--no-recurse-submodules", tool.url, "main",
        what="The download failed", timeout=_GIT_S)
    new = git("rev-parse", "FETCH_HEAD", what="The download cannot be read")
    if new != old:
        apart, said = tools.git(folder, "merge-base", "--is-ancestor", old, new, timeout=600)
        if apart < 0:
            raise Failed(f"git gave no answer: {said[:200]}.")
        if apart:
            raise NotDone("It has commits of its own, so it can only be updated by hand.")
        updates.write_json(notes, {**begun(), str(folder): new})
        try:
            git("merge", "--ff-only", "-q", "FETCH_HEAD", what="The new files cannot be written")
            if not _usable(folder):
                raise Failed("The new version lacks its list of exploits, so the old one is back.")
        except Failed:
            put_back(old, new)                     # when that fails too, the note stays
            ended()
            raise
        ended()
    return tools.utc(git("log", "-1", "--format=%cI", what="git cannot read its folder"))[:10]


def _usable(folder: Path) -> bool:
    try:
        return (folder / "files_exploits.csv").stat().st_size > 0 and \
            os.access(folder / "searchsploit", os.X_OK)
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# apt: through root's program
# --------------------------------------------------------------------------- #
def _mark(path: Path) -> tuple:
    try:
        st = path.stat()
        return st.st_ino, st.st_mtime_ns
    except OSError:
        return ()


def update_apt(tool: Tool, started_at: str) -> str:
    """Returns what root's program says about it. ``started_at``: since when we ask."""
    allowed = updates.permission()
    if not allowed.ready:
        raise NotDone(allowed.why)
    path, unit = updates.ROOT_RUN / f"{tool.name}.log", updates.root_unit(tool.name)
    before, at = _mark(path), 0
    # At a terminal systemd may ask for a password; the dashboard has nobody to ask.
    argv = ["systemctl", *(["--no-ask-password"] if updates.in_dashboard() else []), "start", unit]
    with tempfile.TemporaryFile() as errors:
        try:
            child = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=errors)
        except OSError as e:
            raise Failed(f"The system could not be asked ({type(e).__name__}).") from e
        while True:
            ended = child.poll() is not None               # asked first: then read to the end
            if _mark(path) != before:
                try:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        f.seek(at)
                        for line in iter(f.readline, ""):
                            print("  " + line.rstrip())
                        at = f.tell()
                except OSError:
                    pass
            if ended:
                break
            time.sleep(0.3)
        errors.seek(0)
        said = errors.read().decode("utf-8", "replace")
    result = updates.root_result(tool.name)
    if not result.get("finished_at") or str(result.get("started_at")) < started_at:
        raise Failed(updates.why_refused(said, tool.name))
    message = str(result.get("message") or "")
    if not result.get("ok"):
        raise Failed(message or updates.why_refused(said, tool.name))
    return message


# --------------------------------------------------------------------------- #
# the job
# --------------------------------------------------------------------------- #
def _note_newest(config, tool: Tool) -> None:
    """An update has just asked the source of this tool: what it has now is the newest."""
    path = updates.folder(config) / "newest.json"
    newest = updates.read_json(path)
    have = tools._known(config)["tools"].get(tool.name) or {}
    if not have.get("full"):
        return
    entry = {"version": have["version"], "full": have["full"], "at": utcnow_iso()}
    if have.get("package"):
        entry["package"] = have["package"]
        old = (newest.get("tools") or {}).get(tool.name) or {}
        if old.get("series"):
            entry["series"] = old["series"]
    newest["tools"] = {**(newest.get("tools") or {}), tool.name: entry}
    updates.write_json(path, newest)


def _chosen(config, names: Sequence[str]) -> Tuple[List[Tool], str]:
    """The tools to update, and what to say about the look for updates that came first."""
    if list(names) != ["all"]:
        return [BY_NAME[name] for name in dict.fromkeys(names)], ""
    trouble = ""
    newest = updates.read_json(updates.folder(config) / "newest.json")
    sources = newest.get("sources") if isinstance(newest.get("sources"), dict) else {}
    limit = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - CHECK_COUNTS_S))
    if (newest.get("checked_at") or "") < limit or any(s.get("why") for s in sources.values()):
        ok, said = tools.check(config)
        trouble = "" if ok else said
    kinds = ("release", "git", "apt")
    chosen = {t.name: t for t in (*tools.with_update(config), *tools.damaged(config))}
    return sorted(chosen.values(), key=lambda t: kinds.index(t.kind)), trouble


# How the tools of a job have fared, and how that is told; the last ones have a reason.
_LINES = {"updated": "Updated: {}.", "repaired": "Repaired: {}.",
          "same": "Nothing newer for {}.", "unread": "Done, but the version cannot be read: {}.",
          "wrong": "Updated, but something is wrong with it: {}.", "left": "Not updated: {}."}


def _fared(state: str, have: dict, after: dict) -> str:
    """The key of _LINES for one tool: from the state of its step, and what was read of it before
    and afterwards."""
    changed = after.get("full") != have.get("full")
    if state != "done":
        return "wrong" if changed and state == "failed" else "left"
    if after.get("tried"):
        return "unread"
    return "updated" if changed else "repaired" if have.get("state") == "damaged" else "same"


def update(config, now: updates.Job, names: Sequence[str]) -> bool:
    """Update these tools, or ["all"] that have an update or are damaged, one after the other. One
    that fails does not keep the others from theirs. Tells the job how it went, and returns
    that."""
    tidy(config)
    tools.read_versions(config)
    chosen, trouble = _chosen(config, names)
    if not chosen:
        now.end(not trouble, trouble or tools.outlook(config))
        return not trouble
    now.plan([(t.name, t.title, t.kind) for t in chosen])
    fared: Dict[str, List[str]] = {key: [] for key in _LINES}
    reason, failed = "", False
    for tool in chosen:
        have = tools._known(config)["tools"].get(tool.name) or {}
        step = now.step(tool.name, "running", **{"from": have.get("version", "")})
        print(f"{tool.title}:")
        try:
            why = ""
            if tool.kind == "release":
                update_release(config, tool)
            elif tool.kind == "git":
                update_git(config, tool)
            elif tool.kind == "apt":
                why = update_apt(tool, step["started_at"])
            else:
                raise NotDone(f"It is updated by hand. {tool.by_hand}"
                              + (f" The command: {tool.command}" if tool.command else ""))
            state = "done"
        except NotDone as e:
            state, why = "skipped", str(e)
        except Failed as e:
            state, why = "failed", str(e)
        except Exception as e:  # noqa: BLE001 - the others still get theirs
            log.exception("update of %s", tool.name)
            state, why = "failed", f"It failed: {e or type(e).__name__}."
        for _attempt in range(2):                      # here it matters that it answers
            after = tools.read_versions(config, again=[tool.name])["tools"][tool.name]
            if not after.get("tried"):
                break
        if state == "done" and after["state"] == "damaged" and not after.get("tried"):
            state, why = "failed", after["note"]
        key = _fared(state, have, after)
        if key in ("updated", "wrong") or state == "done" and tool.kind != "apt":
            _note_newest(config, tool)
        why = why or {"updated": "Updated.", "repaired": "Repaired.",
                      "same": "There is nothing newer.",
                      "unread": "Its version could not be read afterwards."}[key]
        old, new = tools.told_apart({"version": "", "full": "", **have}, after)
        now.step(tool.name, state, why=why, **{"from": old, "to": "" if key == "unread" else new})
        print(f"  {why}")
        fared[key].append(f"{tool.title} {new}" if key in ("updated", "wrong") else tool.title)
        failed |= state == "failed"
        reason = why
    tools.read_versions(config)
    # With several tools the reasons stand beside each of them (now.step), not here once more.
    lines = [_LINES[key].format(", ".join(titles)) + (
        f" {reason}" if len(chosen) == 1 and key in ("wrong", "left") else "")
        for key, titles in fared.items() if titles]
    if trouble:
        lines.append(trouble)
    ok = not failed and any(titles for key, titles in fared.items() if key != "left")
    now.end(ok, " ".join(lines))
    return ok
