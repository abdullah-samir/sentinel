# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Replacing tools with newer ones (core/tool_update.py): whatever goes wrong, what worked before
works afterwards. The programs are little scripts, the repositories lie in the test's own folder,
and the system is a stand-in for systemctl.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import stat
import subprocess
import zipfile
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core import tool_update, tools, updates
from core.config import Config
from core.tool_list import BY_NAME

HTTPX, EXPLOITS, NMAP = (BY_NAME[name] for name in ("httpx", "exploitdb", "nmap"))


def script(version, extra=""):
    return f"#!/bin/sh\n{extra}\necho 'Current Version: v{version}'\n"


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path / "appliance")


# --------------------------------------------------------------------------- #
# release
# --------------------------------------------------------------------------- #
class Site:
    """GitHub's side: a release with its zip and its checksums."""

    def __init__(self, folder, monkeypatch):
        self.folder, self.monkeypatch, self.fetched = folder, monkeypatch, []
        folder.mkdir()
        monkeypatch.setattr(tool_update.platform, "machine", lambda: "aarch64")
        monkeypatch.setattr(tools, "latest_release", lambda tool: self.release)
        monkeypatch.setattr(tool_update, "download", self.download)

    def offer(self, version, program=None, member="httpx", checksum=None, arch="arm64"):
        packed, sums = (f"httpx_{version}_{end}" for end in (f"linux_{arch}.zip", "checksums.txt"))
        with zipfile.ZipFile(self.folder / packed, "w") as z:
            z.writestr("README.md", "x")
            z.writestr(member, program or script(version))
        checksum = checksum or hashlib.sha256((self.folder / packed).read_bytes()).hexdigest()
        (self.folder / sums).write_text(f"{'0' * 64}  another.zip\n{checksum}  {packed}\n")
        self.release = {"version": version, "assets": {
            name: {"url": f"https://github.com/{HTTPX.repo}/releases/download/v{version}/{name}",
                   "size": (self.folder / name).stat().st_size} for name in (packed, sums)}}

    def download(self, url, into, size):
        self.fetched.append(url)
        data = (self.folder / url.rsplit("/", 1)[1]).read_bytes()
        into.write_bytes(data)
        return hashlib.sha256(data).hexdigest()


@pytest.fixture
def site(tmp_path, monkeypatch):
    return Site(tmp_path / "site", monkeypatch)


@pytest.fixture
def httpx(tmp_path, config):
    program = tmp_path / "pd-tools" / "httpx"
    program.parent.mkdir()
    program.write_text(script("1.13.0"))
    program.chmod(0o755)
    config.httpx_path = str(program)
    return program


def alone(program):
    """Nothing is left beside the program."""
    return [p.name for p in program.parent.iterdir()] == [program.name]


def test_a_release_takes_the_place_of_the_old_one(config, site, httpx, capsys):
    httpx.chmod(0o750)
    site.offer("1.13.1")
    assert tool_update.update_release(config, HTTPX) == "1.13.1"
    assert httpx.read_text() == script("1.13.1") and alone(httpx)
    assert stat.S_IMODE(httpx.stat().st_mode) == 0o750
    assert "the checksum is right" in capsys.readouterr().out


def test_behind_a_link_the_file_itself_is_replaced(config, site, httpx, tmp_path):
    link = tmp_path / "httpx"
    link.symlink_to(httpx)
    config.httpx_path = str(link)
    site.offer("1.13.1")
    tool_update.update_release(config, HTTPX)
    assert link.is_symlink() and httpx.read_text() == script("1.13.1") and alone(httpx)


def test_nothing_is_fetched_when_there_is_nothing_newer(config, site, httpx):
    for version in ("1.13.0", "1.12.9"):
        site.offer(version)
        assert tool_update.update_release(config, HTTPX) == "1.13.0"
    assert site.fetched == []


def test_a_program_that_does_not_run_any_more_is_replaced(config, site, httpx):
    httpx.write_text("#!/bin/sh\nexit 1\n")
    site.offer("1.13.1")
    assert tool_update.update_release(config, HTTPX) == "1.13.1"


@pytest.mark.parametrize("offer, words", [
    ({"checksum": "f" * 64}, "does not match its published checksum"),
    ({"program": script("9.9.9")}, "does not say its version on this Pi"),
    ({"program": "#!/bin/sh\nexit 1\n"}, "does not say its version on this Pi"),
    ({"member": "../httpx"}, "does not hold what was expected"),
    ({"member": "bin/httpx"}, "does not hold what was expected"),
    ({"arch": "amd64"}, "has no file httpx_1.13.1_linux_arm64.zip")])
def test_a_download_that_is_not_right_changes_nothing(config, site, httpx, offer, words):
    site.offer("1.13.1", **offer)
    with pytest.raises(tool_update.Failed, match=words):
        tool_update.update_release(config, HTTPX)
    assert httpx.read_text() == script("1.13.0") and alone(httpx)


def test_a_new_one_that_is_too_slow_is_not_used(config, site, httpx, monkeypatch):
    site.offer("1.13.1")
    real = tools._ask
    monkeypatch.setattr(tools, "_ask", lambda argv, timeout: None if tool_update.WORK in argv[0]
                        else real(argv, timeout))
    with pytest.raises(tool_update.Failed, match="the old one stays"):
        tool_update.update_release(config, HTTPX)
    assert httpx.read_text() == script("1.13.0") and alone(httpx)


def test_no_checksum_no_update(config, site, httpx):
    site.offer("1.13.1")
    (site.folder / "httpx_1.13.1_checksums.txt").write_text("")
    with pytest.raises(tool_update.Failed, match="checksum"):
        tool_update.update_release(config, HTTPX)
    assert httpx.read_text() == script("1.13.0")


def test_a_file_from_another_address_is_not_fetched(config, site, httpx):
    site.offer("1.13.1")
    for asset in site.release["assets"].values():
        asset["url"] = asset["url"].replace("https://github.com/", "https://github.com.example/")
    with pytest.raises(tool_update.Failed, match="has no file"):
        tool_update.update_release(config, HTTPX)
    assert site.fetched == []


def test_the_old_one_comes_back_when_the_new_one_fails_in_its_place(config, site, httpx):
    fails = 'case "$0" in */pd-tools/httpx) exit 1;; esac'
    site.offer("1.13.1", program=script("1.13.1", extra=fails))
    with pytest.raises(tool_update.Failed, match="the old one is back"):
        tool_update.update_release(config, HTTPX)
    assert httpx.read_text() == script("1.13.0") and alone(httpx)
    assert os.access(httpx, os.X_OK)


def test_too_little_room_for_it(config, site, httpx, monkeypatch):
    site.offer("1.13.1")
    monkeypatch.setattr(tool_update.shutil, "disk_usage",
                        lambda path: SimpleNamespace(free=updates.MIN_FREE))
    with pytest.raises(tool_update.NotDone, match="too full"):
        tool_update.update_release(config, HTTPX)
    assert site.fetched == []


def test_what_a_killed_update_left_is_cleared_away(config, site, httpx):
    left = httpx.parent / tool_update.WORK
    left.mkdir()
    (left / "packed").write_text("half")
    tool_update.tidy(config)
    assert alone(httpx)


def test_a_download(tmp_path, monkeypatch):
    import httpx as client
    body = b"x" * 5000

    def answer(request):
        if request.url.path == "/moved":
            return client.Response(302, headers={"Location": "https://github.com/there"})
        if request.url.path == "/gone":
            return client.Response(404)
        assert request.headers["User-Agent"] == tools.USER_AGENT
        return client.Response(200, content=body)
    real = client.Client(transport=client.MockTransport(answer))
    monkeypatch.setattr(client, "stream", lambda *a, **how: real.stream(
        *a, **{k: v for k, v in how.items() if k != "timeout"}))
    into = tmp_path / "f"
    assert tool_update.download("https://github.com/moved", into, 5000) == \
        hashlib.sha256(body).hexdigest() and into.read_bytes() == body
    with pytest.raises(tool_update.Failed, match="larger than announced"):
        tool_update.download("https://github.com/there", into, 4000)
    with pytest.raises(tool_update.Failed, match="not complete"):
        tool_update.download("https://github.com/there", into, 6000)
    with pytest.raises(tool_update.Failed, match="does not know this address"):
        tool_update.download("https://github.com/gone", into, 5000)


def test_a_download_that_drips_is_given_up(tmp_path, monkeypatch):
    """Each byte comes in time, all of them never. The lock is held as long as that."""
    import httpx as client
    minutes = itertools.count()

    def drip():
        for _ in range(100):
            yield b"x"
        pytest.fail("nobody looked at the clock")
    real = client.Client(transport=client.MockTransport(
        lambda request: client.Response(200, content=drip())))
    monkeypatch.setattr(client, "stream", lambda *a, **how: real.stream(*a))
    monkeypatch.setattr(tool_update, "time", SimpleNamespace(monotonic=lambda: 60 * next(minutes)))
    with pytest.raises(tool_update.Failed, match="longer than half an hour"):
        tool_update.download("https://github.com/x", tmp_path / "f", 1_000_000)


# --------------------------------------------------------------------------- #
# git
# --------------------------------------------------------------------------- #
def git(folder, *argv):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    for who in ("AUTHOR", "COMMITTER"):
        env |= {f"GIT_{who}_NAME": "x", f"GIT_{who}_EMAIL": "x@example.org",
                f"GIT_{who}_DATE": git.day}
    return subprocess.run(["git", "-C", str(folder), *argv], env=env, check=True, text=True,
                          capture_output=True).stdout.strip()


@pytest.fixture
def exploits(tmp_path, config):
    """The repository of Exploit-DB, and this Pi's shallow checkout of it, one commit behind."""
    git.day = "2026-12-04T10:00:00+01:00"
    source, here = tmp_path / "source", tmp_path / "exploitdb"
    source.mkdir()
    git(source, "init", "-q", "-b", "main")
    (source / "searchsploit").write_text("#!/bin/sh\n")
    (source / "searchsploit").chmod(0o755)
    for day in ("2026-12-01", "2026-12-04"):
        git.day = f"{day}T10:00:00+01:00"
        (source / "files_exploits.csv").write_text(f"exploits of {day}\n")
        git(source, "add", "-A")
        git(source, "commit", "-q", "-m", day)
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{source}", str(here))

    def publish(**files):
        git.day = "2026-12-24T10:00:00+01:00"
        for name, text in {"files_exploits.csv": "newer\n", **files}.items():
            (source / name).unlink(missing_ok=True)
            if text is not None:
                (source / name).write_text(text)
        git(source, "add", "-A")
        git(source, "commit", "-q", "-m", "newer")
    config.exploitdb_path = str(here)
    return here, publish, replace(EXPLOITS, url=f"file://{source}")


def test_a_checkout_is_brought_forward(config, exploits):
    here, publish, tool = exploits
    assert tool_update.update_git(config, tool) == "2026-12-04"               # nothing newer
    publish()
    assert tool_update.update_git(config, tool) == "2026-12-24"
    assert (here / "files_exploits.csv").read_text() == "newer\n"
    assert git(here, "status", "--porcelain") == ""
    assert updates.read_json(updates.folder(config) / tools.REPAIR) == {}


def test_changes_by_hand_are_not_overwritten(config, exploits):
    here, publish, tool = exploits
    publish()
    (here / "files_exploits.csv").write_text("mine\n")
    with pytest.raises(tool_update.NotDone, match="changed by hand"):
        tool_update.update_git(config, tool)
    assert (here / "files_exploits.csv").read_text() == "mine\n"
    git(here, "commit", "-q", "-a", "-m", "mine")
    with pytest.raises(tool_update.NotDone, match="commits of its own"):
        tool_update.update_git(config, tool)
    assert (here / "files_exploits.csv").read_text() == "mine\n"


@pytest.mark.parametrize("files", [{"files_exploits.csv": ""}, {"files_exploits.csv": None},
                                   {"searchsploit": None}])
def test_a_version_without_its_contents_is_taken_back(config, exploits, files):
    here, publish, tool = exploits
    before = git(here, "rev-parse", "HEAD")
    publish(**files)
    with pytest.raises(tool_update.Failed, match="the old one is back"):
        tool_update.update_git(config, tool)
    assert git(here, "rev-parse", "HEAD") == before and git(here, "status", "--porcelain") == ""
    assert (here / "files_exploits.csv").read_text() == "exploits of 2026-12-04\n"


def test_an_update_that_was_cut_short_is_put_right(config, exploits):
    here, publish, tool = exploits
    publish()
    updates.write_json(updates.folder(config) / tools.REPAIR, {str(here): "x", "/other": "y"})
    (here / "files_exploits.csv").write_text("half")
    (here / ".git" / "index.lock").touch()
    assert tools._from_checkout(config, tool)["state"] == "damaged"
    assert tool_update.update_git(config, tool) == "2026-12-24"
    assert updates.read_json(updates.folder(config) / tools.REPAIR) == {"/other": "y"}
    assert tools._from_checkout(config, tool)["state"] == "ok"


def test_a_new_file_of_an_update_that_was_cut_short_is_not_in_the_way(config, exploits):
    """git wrote it and was killed before it noted it: it does not know the file, and would not
    overwrite it."""
    here, publish, tool = exploits
    publish(shellcode="new\n")
    source = tool.url.removeprefix("file://")
    updates.write_json(updates.folder(config) / tools.REPAIR,
                       {str(here): git(source, "rev-parse", "HEAD")})
    git(here, "fetch", "-q", tool.url, "main")
    (here / "shellcode").write_text("ne")
    (here / "notes of mine").write_text("mine")
    assert tool_update.update_git(config, tool) == "2026-12-24"
    assert (here / "shellcode").read_text() == "new\n"
    assert (here / "notes of mine").read_text() == "mine"


def test_new_files_that_could_not_all_be_written_are_taken_away(config, exploits, monkeypatch):
    here, publish, tool = exploits
    publish(shellcode="new\n")
    real, full = tools.git, [True]

    def on_a_full_disk(folder, *argv, **how):
        if argv[0] == "merge" and full:
            (here / "shellcode").write_text("ne")
            return 128, "fatal: No space left on device"
        return real(folder, *argv, **how)
    monkeypatch.setattr(tools, "git", on_a_full_disk)
    with pytest.raises(tool_update.Failed, match="No space left"):
        tool_update.update_git(config, tool)
    assert not (here / "shellcode").exists() and git(here, "status", "--porcelain") == ""
    assert tools._from_checkout(config, tool)["state"] == "ok"
    full.clear()
    assert tool_update.update_git(config, tool) == "2026-12-24"


def test_a_lock_of_a_git_that_was_killed(config, exploits):
    here, publish, tool = exploits
    publish()
    lock = here / ".git" / "index.lock"
    lock.touch()                                   # just now: somebody may be at work
    with pytest.raises(tool_update.Failed):
        tool_update.update_git(config, tool)
    assert lock.exists() and (here / "files_exploits.csv").read_text() == "exploits of 2026-12-04\n"
    updates.write_json(updates.folder(config) / tools.REPAIR, {})
    os.utime(lock, (1, 1))
    assert tool_update.update_git(config, tool) == "2026-12-24"


def test_git_that_is_too_slow_does_not_say_that_there_are_commits(config, exploits, monkeypatch):
    here, publish, tool = exploits
    publish()
    real = tools.git
    monkeypatch.setattr(tools, "git", lambda folder, *argv, **how: (-1, "timed out") if argv[0] ==
                        "merge-base" else real(folder, *argv, **how))
    with pytest.raises(tool_update.Failed, match="git gave no answer: timed out"):
        tool_update.update_git(config, tool)
    assert (here / "files_exploits.csv").read_text() == "exploits of 2026-12-04\n"


def test_a_repository_that_cannot_be_reached(config, exploits):
    _here, _publish, tool = exploits
    with pytest.raises(tool_update.Failed, match="The download failed"):
        tool_update.update_git(config, replace(tool, url="file:///nowhere/at/all"))


def test_nothing_in_the_checkout_is_run(config, exploits, tmp_path):
    here, publish, tool = exploits
    publish()
    for hook in ("post-merge", "post-checkout", "reference-transaction"):
        (here / ".git" / "hooks").mkdir(exist_ok=True)
        (here / ".git" / "hooks" / hook).write_text(f"#!/bin/sh\ntouch {tmp_path}/ran\n")
        (here / ".git" / "hooks" / hook).chmod(0o755)
    tool_update.update_git(config, tool)
    assert not (tmp_path / "ran").exists()


# --------------------------------------------------------------------------- #
# apt, through root's program
# --------------------------------------------------------------------------- #
@pytest.fixture
def system(tmp_path, monkeypatch):
    """systemctl that runs `does` for root's program; returns how to set it."""
    run, programs = tmp_path / "run", tmp_path / "bin"
    run.mkdir()
    programs.mkdir()
    monkeypatch.setattr(updates, "ROOT_RUN", run)
    monkeypatch.setattr(updates, "permission", lambda **how: updates.Permission(True))
    monkeypatch.setattr(updates, "in_dashboard", lambda: True)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")

    def set_up(does):
        fake = programs / "systemctl"
        fake.write_text(f"#!/bin/sh\necho \"$@\" >> {tmp_path}/asked\ncd {run}\n{does}\n")
        fake.chmod(0o755)
    set_up.asked = lambda: (tmp_path / "asked").read_text().splitlines()
    set_up.run = run
    return set_up


def result(**said):
    return json.dumps({"name": "nmap", "started_at": "2099-01-01T00:00:00Z",
                       "finished_at": "2099-01-01T00:01:00Z", "ok": True, "message": "Updated.",
                       **said})


NOW = "2026-12-24T12:00:00Z"


def test_the_system_is_asked_and_its_words_are_shown(system, capsys):
    (system.run / "nmap.log").write_text("of the last time\n")
    system(f"rm nmap.log; echo Unpacking > nmap.log; sleep 0.5; echo Ready >> nmap.log\n"
           f"echo '{result()}' > nmap.json")
    assert tool_update.update_apt(NMAP, NOW) == "Updated."
    assert system.asked() == ["--no-ask-password start sentinel-tool-update@nmap.service"]
    assert capsys.readouterr().out == "  Unpacking\n  Ready\n"


def test_the_system_refuses_or_fails(system):
    system(f"echo '{result(ok=False, message='The disk is too full.')}' > nmap.json; exit 1")
    with pytest.raises(tool_update.Failed, match="The disk is too full"):
        tool_update.update_apt(NMAP, NOW)
    # only an old result, or none: then it is systemd that has something to say
    (system.run / "nmap.json").write_text(result(started_at="2001-01-01T00:00:00Z"))
    system("echo 'Failed to start: Access denied' >&2; exit 4")
    with pytest.raises(tool_update.Failed, match="the rule for it is missing"):
        tool_update.update_apt(NMAP, NOW)
    system("exit 1")
    with pytest.raises(tool_update.Failed, match="journalctl -u sentinel-tool-update@nmap"):
        tool_update.update_apt(NMAP, NOW)


def test_without_permission_nothing_is_asked(system, monkeypatch):
    system("exit 0")
    monkeypatch.setattr(updates, "permission", lambda **how: updates.Permission(False, "Not here."))
    with pytest.raises(tool_update.NotDone, match="Not here"):
        tool_update.update_apt(NMAP, NOW)
    with pytest.raises(FileNotFoundError):
        system.asked()


def test_at_a_terminal_systemd_may_ask_for_a_password(system, monkeypatch):
    monkeypatch.setattr(updates, "in_dashboard", lambda: False)
    system(f"echo '{result()}' > nmap.json")
    tool_update.update_apt(NMAP, NOW)
    assert system.asked() == ["start sentinel-tool-update@nmap.service"]


# --------------------------------------------------------------------------- #
# several of them
# --------------------------------------------------------------------------- #
@pytest.fixture
def several(config, monkeypatch):
    """httpx, nuclei and Exploit-DB have an update, and so has nmap; `does` says how each goes:
    "same", an error, or both. `silent` ones do not say their version afterwards."""
    have = {"httpx": "1", "nuclei": "1", "exploitdb": "1", "nmap": "1"}
    does, asked, broken, silent = {}, [], set(), set()

    def one(tool):
        asked.append(tool.name)
        now = does.get(tool.name)
        if isinstance(now, BaseException):
            raise now
        if now != "same":
            have[tool.name] = "2"
            broken.discard(tool.name)
        if isinstance(now, tuple):
            raise now[0]
        return "Updated, with 1 package that it needs." if tool.kind == "apt" else "2"
    monkeypatch.setattr(tool_update, "update_release", lambda config, tool: one(tool))
    monkeypatch.setattr(tool_update, "update_git", lambda config, tool: one(tool))
    monkeypatch.setattr(tool_update, "update_apt", lambda tool, since: one(tool))
    monkeypatch.setattr(tool_update, "tidy", lambda config: None)

    def known(config=None, again=()):
        read.extend(again)
        return {"tools": {name: {"version": tools.short(have.get(name, "")),
                                 "full": have.get(name, ""), "note": "It is broken.",
                                 "state": "damaged" if name in broken else "ok",
                                 **({"tried": {"key": "", "at": 0}} if name in silent else {})}
                          for name in {**have, **dict.fromkeys(broken)}}}
    read = []
    monkeypatch.setattr(tools, "read_versions", known)
    monkeypatch.setattr(tools, "_known", known)
    updates.write_json(updates.folder(config) / "newest.json", {
        "checked_at": "2099-01-01T00:00:00Z",
        "tools": {name: {"version": "2", "full": "2", "at": "2026-12-20T00:00:00Z"}
                  for name in have}})
    monkeypatch.setattr(tools, "check", lambda config: pytest.fail("checked"))

    def go(*names):
        with updates.job(config, "update", "x") as now:
            ok = tool_update.update(config, now, list(names))
        seen = updates.view(config, "update")
        assert seen["state"] == ("done" if ok else "failed")
        return seen
    go.does, go.asked, go.have, go.broken = does, asked, have, broken
    go.silent, go.read = silent, read
    return go


def test_all_that_have_an_update(several, config):
    several.have["nuclei"] = "2"                                              # is up to date
    seen = several("all")
    assert several.asked == ["httpx", "exploitdb", "nmap"]                    # the system last
    assert seen["state"] == "done" and seen["message"] == "Updated: httpx 2, Exploit-DB 2, Nmap 2."
    assert [(s["from"], s["to"], s["state"]) for s in seen["steps"]] == [("1", "2", "done")] * 3
    assert seen["steps"][2]["why"] == "Updated, with 1 package that it needs."
    assert several("all")["message"] == "Every tool is up to date."
    newest = updates.read_json(updates.folder(config) / "newest.json")["tools"]
    assert newest["httpx"]["at"] > "2026-12-20T00:00:00Z"


def test_all_includes_what_an_update_can_repair(several):
    several.have.update(httpx="2", nuclei="2", exploitdb="2", nmap="2")
    several.broken.update({"nuclei", "wifi-driver"})                   # the driver: by hand
    seen = several("all")
    assert seen["message"] == "Repaired: Nuclei." and several.asked == ["nuclei"]
    assert seen["state"] == "done" and several.read == ["nuclei"]            # read in any case


def test_what_is_still_broken_afterwards_is_not_repaired(several):
    several.broken.add("nuclei")
    several.does["nuclei"] = "same"
    seen = several("nuclei")
    assert (seen["state"], seen["message"]) == ("failed", "Not updated: Nuclei. It is broken.")


def test_a_newer_version_that_has_a_fault_is_told_as_both(several, config):
    """The package was replaced, and then its service did not start."""
    several.does["nmap"] = (tool_update.Failed("Its service did not start."),)
    seen = several("nmap")
    assert seen["state"] == "failed" and seen["message"] == (
        "Updated, but something is wrong with it: Nmap 2. Its service did not start.")
    assert [seen["steps"][0][key] for key in ("from", "to", "state")] == ["1", "2", "failed"]
    noted = updates.read_json(updates.folder(config) / "newest.json")["tools"]["nmap"]
    assert noted["at"] > "2026-12-20T00:00:00Z"


def test_when_only_the_packaging_is_newer_that_is_shown(several, monkeypatch):
    several.have["nmap"] = "1:2-1+deb13u4"

    def packaged(tool, since):
        several.have["nmap"] = "1:2-1+deb13u5"
        return "Updated."
    monkeypatch.setattr(tool_update, "update_apt", packaged)
    seen = several("nmap")
    assert seen["message"] == "Updated: Nmap 2-1+deb13u5."
    assert (seen["steps"][0]["from"], seen["steps"][0]["to"]) == ("2-1+deb13u4", "2-1+deb13u5")


def test_a_version_that_cannot_be_read_afterwards_is_not_called_the_same(several):
    several.does["httpx"] = "same"
    several.silent.add("httpx")
    seen = several("httpx")
    assert seen["message"] == "Done, but the version cannot be read: httpx."
    assert several.read == ["httpx", "httpx"]                                 # asked twice


def test_one_that_fails_does_not_stop_the_others(several):
    several.does.update(httpx=tool_update.Failed("Why."), nuclei=RuntimeError("odd"))
    seen = several("all")
    assert len(several.asked) == 4 and seen["state"] == "failed"
    assert [s["state"] for s in seen["steps"]] == ["failed", "failed", "done", "done"]
    # each of them says why in its own line
    assert seen["message"] == "Updated: Exploit-DB 2, Nmap 2. Not updated: httpx, Nuclei."
    assert seen["steps"][0]["why"] == "Why." and "odd" in seen["steps"][1]["why"]


def test_what_may_not_be_done_is_skipped(several):
    several.does["nmap"] = tool_update.NotDone("It needs root.")
    seen = several("all")
    assert seen["state"] == "done" and seen["message"].endswith("Not updated: Nmap.")
    assert (seen["steps"][-1]["state"], seen["steps"][-1]["why"]) == ("skipped", "It needs root.")
    seen = several("nmap")
    assert seen["state"] == "failed"                                          # nothing was done
    assert seen["message"] == "Not updated: Nmap. It needs root."             # a single one


def test_one_by_name(several):
    several.does["httpx"] = "same"
    seen = several("httpx", "httpx")
    assert several.asked == ["httpx"] and seen["message"] == "Nothing newer for httpx."
    several.have["cloudflared"] = "1"
    seen = several("cloudflared")
    assert "It is updated by hand" in seen["message"] and "cloudflared update" in seen["message"]


def test_all_looks_first_when_the_last_look_is_old(several, config, monkeypatch):
    path = updates.folder(config) / "newest.json"
    updates.write_json(path, {**updates.read_json(path), "checked_at": "2026-01-01T00:00:00Z"})
    looked = []
    monkeypatch.setattr(tools, "check", lambda config: looked.append(1) or (False, "No GitHub."))
    assert several("all")["message"].endswith("No GitHub.") and looked == [1]


def test_all_looks_first_when_a_source_gave_no_answer(several, config, monkeypatch):
    path = updates.folder(config) / "newest.json"
    for why, times in (("", 0), ("it did not answer in time", 1)):
        updates.write_json(path, {**updates.read_json(path), "sources": {
            "github": {"at": "2099-01-01T00:00:00Z", "why": why}, "apt": {"at": "x", "why": ""}}})
        looked = []
        monkeypatch.setattr(tools, "check", lambda config: looked.append(1) or (True, ""))
        several("all")
        assert len(looked) == times


def test_with_nothing_to_do_it_is_said_what_is_not_known(several, config):
    several.have.clear()
    several.have.update(httpx="2", ngrok="3")
    assert several("all")["message"] == ("No update is known. Whether there is a newer version is "
                                         "not known for 1 tool (ngrok).")
