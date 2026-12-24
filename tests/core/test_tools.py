# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The installed tools (core/tools.py): reading their versions, asking for newer ones, and what a
page gets to see. The programs, the package manager and the websites are stand-ins.
"""
from __future__ import annotations

import json
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest

from core import cli, readiness, registry, tools, updates
from core.config import Config
from core.tool_list import BY_NAME, GROUPS, TOOLS

GONE = tools.Unreachable("it cannot be reached; perhaps there is no internet")


class Pi:
    """A made-up machine: its packages, its programs, and what the internet says."""

    def __init__(self, tmp_path, monkeypatch):
        self.dpkg = tmp_path / "dpkg"
        self.dpkg.mkdir()
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.packages, self.policy, self.releases = {}, "", {}
        self.commit = {"id": "a" * 40, "at": "2026-12-24T13:31:06Z"}
        self.update_says = (0, "Hit:1 https://debian.example.org trixie InRelease\n")
        self.asked, self.reads = [], 0
        self.changed()
        self.config = Config(root=tmp_path)
        for name in ("httpx", "tlsx", "nuclei"):
            setattr(self.config, f"{name}_path", str(self.bin / name))
        self.config.exploitdb_path = str(tmp_path / "nowhere")
        monkeypatch.setenv("HOME", str(tmp_path))               # some tools lie in the home
        monkeypatch.setattr(tools, "DPKG", self.dpkg)
        monkeypatch.setattr(tools, "DKMS", tmp_path / "dkms")
        monkeypatch.setattr(tools, "installed_packages", self._installed)
        monkeypatch.setattr(tools, "which", self._which)
        monkeypatch.setattr(tools, "shown", self._shown)
        monkeypatch.setattr(tools, "_ask", self._ask)
        monkeypatch.setattr(tools, "latest_release", self._release)
        monkeypatch.setattr(tools, "latest_commit", self._commit)
        monkeypatch.setattr(tools, "_libraries", lambda: [{"name": "x", "version": "1"}])
        self._really_ask = subprocess.run

    def changed(self):
        """dpkg has written its list."""
        (self.dpkg / "status").write_text(repr(sorted(self.packages.items())) + str(time.time_ns()))

    def install(self, name, version, source="", status="installed"):
        self.packages[name] = {"version": version, "status": status, "source": source or name}
        self.changed()

    def program(self, name, says):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\necho '{says}'\n")
        path.chmod(0o755)
        return path

    def _installed(self):
        self.reads += 1
        return {name: dict(now) for name, now in self.packages.items()}

    def _which(self, name, path=None):
        if name == "apt-get":
            return "/usr/bin/apt-get"
        found = Path(name) if "/" in name else self.bin / name
        return str(found) if found.exists() else None

    def _shown(self, argv, timeout, env=None):
        self.asked.append(argv)
        return self.update_says

    def _ask(self, argv, timeout=10):
        if argv[0] == "apt-cache":
            return self.policy
        if argv[0] == "dpkg":
            return "arm64\n"
        return self._really_ask(argv, capture_output=True, text=True).stdout

    def _release(self, tool):
        said = self.releases.get(tool.name, GONE)
        if isinstance(said, Exception):
            raise said
        return {"version": said, "assets": {}}

    def _commit(self, tool):
        if isinstance(self.commit, Exception):
            raise self.commit
        return self.commit

    def row(self, name, **how):
        seen = tools.overview(self.config, wait=True, **how)
        return next((t for g in seen["groups"] for t in g["tools"] if t["name"] == name), None)


@pytest.fixture
def pi(tmp_path, monkeypatch):
    return Pi(tmp_path, monkeypatch)


def policy(**candidates):
    """What `apt-cache policy` prints for {package: (installed, candidate, host)}."""
    out = []
    for name, (have, offer, host) in candidates.items():
        out += [f"{name.replace('_', '-')}:", f"  Installed: {have or '(none)'}",
                f"  Candidate: {offer or '(none)'}", "  Version table:"]
        if offer and offer != have:
            out += [f"     {offer} 500", f"        500 https://{host}/debian trixie/main arm64 "
                                         "Packages"]
        if have:
            out += [f" *** {have} 500", f"        500 https://{host}/debian trixie/main arm64 "
                                        "Packages", "        100 /var/lib/dpkg/status"]
    return "\n".join(out) + "\n"


DEBIAN, ZEEK = "debian.example.org", "zeek.example.org"


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
def test_the_list_is_sound():
    assert len(BY_NAME) == len(TOOLS)
    for tool in TOOLS:
        assert tool.kind in ("apt", "release", "git", "manual") and tool.group in dict(GROUPS)
        assert tool.title and tool.purpose
        assert (tool.kind == "apt") <= bool(tool.packages and tool.sources), tool.name
        assert (tool.kind == "release") <= bool(tool.repo and tool.ask), tool.name
        assert (tool.kind == "manual") == bool(tool.by_hand), tool.name
        for url in filter(None, (tool.url, tool.api)):
            assert url.startswith("https://gitlab.com/")


def test_every_program_that_a_module_needs_is_in_the_list():
    registry.discover()
    known = {command for tool in TOOLS for command in tool.commands}
    modules = registry.all_modules()
    for name, module in modules.items():
        assert set(module.manifest.requires_tools) <= known, name
    for tool in TOOLS:
        assert set(tool.used_by) <= set(modules), tool.name


# --------------------------------------------------------------------------- #
# versions
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("later, earlier", [
    ("1:7.0.10-1+deb13u4", "1:7.0.10-1+deb13u3"), ("2:1.0", "1:9.0"), ("1.10", "1.9"),
    ("1.0", "1.0~rc1"), ("1.0-1", "1.0-1~bpo1"), ("2026.12.2", "2026.10.5"), ("1.0a", "1.0"),
    ("1.13.1", "1.13.0"), ("7.95+dfsg-4", "7.95+dfsg-3"), ("1.0+b1", "1.0"),
    ("2026-10-R1", "2026-09-R1")])
def test_which_version_is_later(later, earlier):
    assert tools.newer(later, earlier)
    assert not tools.newer(earlier, later) and not tools.newer(later, later)


@pytest.mark.parametrize("full, short", [
    ("1:7.0.10-1+deb13u4", "7.0.10"), ("7.95+dfsg-3", "7.95"), ("2026-10-R1", "2026-10-R1"),
    ("1:1.7+git20230807.4bf83f1a-2", "1.7"), ("6.9-1+b1", "6.9"), ("3.09b-4+b1", "3.09b"),
    ("6.2.6+ds2-1+b1", "6.2.6"), ("1.106.6", "1.106.6"), ("2:2.10-24+rpt3", "2.10")])
def test_a_version_as_its_makers_write_it(full, short):
    assert tools.short(full) == short


def test_a_version_in_what_programs_say(pi):
    for name, says, version in (
            ("httpx", "[\033[34mINF\033[0m] Current Version: v1.13.0", "1.13.0"),
            ("tlsx", "[INF] Current version: v1.5.0", "1.5.0"),
            ("nuclei", "[INF] Nuclei Engine Version: v3.11.1", "3.11.1"),
            ("cloudflared", "cloudflared version 2026.10.5 (built 2026-10-14)", "2026.10.5"),
            ("ngrok", "ngrok version 3.39.11", "3.39.11")):
        plain = says.replace("\033[34m", "").replace("\033[0m", "")
        assert tools.version_in(BY_NAME[name], plain) == version
    pi.program("httpx", "Current Version: v1.13.0")
    assert pi.row("httpx")["installed"] == "1.13.0"
    pi.program("httpx", "Illegal instruction")
    row = pi.row("httpx")
    assert row["state"] == "damaged" and "does not say its version" in row["note"]
    assert row["needed_by"] and row["can_update"]                  # an update may repair it


def test_a_tool_that_is_missing_names_who_needs_it(pi):
    row = pi.row("nmap")
    assert (row["state"], row["label"], row["installed"]) == ("missing", "not installed", "")
    assert "Recon (nmap)" in row["needed_by"] and not row["can_update"]
    assert pi.row("john") is None                                  # nothing here needs it


def test_half_an_installation_is_not_called_installed(pi):
    pi.install("nmap", "7.95-1")
    pi.install("nmap-common", "7.96-1", source="nmap", status="unpacked")
    row = pi.row("nmap")
    assert row["state"] == "damaged" and "cut short" in row["note"]


def test_a_tool_of_many_packages(pi):
    pi.install("kismet", "9-1")
    pi.install("kismet-core", "2026-10-R1")
    assert pi.row("kismet")["installed_full"] == "2026-10-R1"
    pi.install("kismet-capture-x", "1", status="half-configured")
    assert pi.row("kismet")["state"] == "damaged"


def test_a_program_from_elsewhere_has_no_known_version(pi):
    pi.program("nmap", "x")
    row = pi.row("nmap")
    assert row["state"] == "manual" and "not installed from the system's packages" in row["note"]


def test_the_driver_that_does_not_fit_the_kernel(pi, tmp_path, monkeypatch):
    monkeypatch.setattr(tools.platform, "release", lambda: "6.18.50-x")
    assert pi.row("wifi-driver")["state"] == "missing"
    built = tmp_path / "dkms" / "realtek-rtl8188eus" / "5.3.9~20221105"
    built.mkdir(parents=True)
    row = pi.row("wifi-driver")
    assert row["state"] == "damaged" and "not built for the kernel" in row["note"]
    (built / "6.18.50-x").mkdir()
    (built.parent / "x").touch()
    row = pi.row("wifi-driver")
    assert (row["state"], row["installed"]) == ("manual", "5.3.9") and row["note"]


# --------------------------------------------------------------------------- #
# a page never waits
# --------------------------------------------------------------------------- #
def test_versions_are_read_again_only_after_a_change(pi):
    pi.install("nmap", "7.95-1")
    assert pi.row("nmap")["installed"] == "7.95"
    before = pi.reads
    assert pi.row("nmap")["installed"] == "7.95" and pi.reads == before
    pi.install("nmap", "7.96-1")
    assert pi.row("nmap")["installed"] == "7.96" and pi.reads == before + 1


def test_a_page_gets_what_is_known_and_the_rest_later(pi, monkeypatch):
    pi.install("nmap", "7.95-1")
    go, real = threading.Event(), pi._installed
    monkeypatch.setattr(tools, "installed_packages", lambda: go.wait(10) and real())
    began = time.monotonic()
    first = tools.overview(pi.config)
    assert first["reading"] and all(not g["tools"] for g in first["groups"])
    assert tools.overview(pi.config)["reading"]                    # one reader is enough
    assert time.monotonic() - began < 2
    assert sum(t.name == "tool-versions" for t in threading.enumerate()) == 1
    go.set()
    deadline = time.monotonic() + 10
    while tools.overview(pi.config)["reading"] and time.monotonic() < deadline:
        time.sleep(0.02)
    seen = tools.overview(pi.config)
    assert not seen["reading"]
    assert seen["groups"][0]["tools"][0]["installed"] == "7.95"


def test_notes_that_cannot_be_written_are_kept_in_mind(pi, monkeypatch):
    pi.install("nmap", "7.95-1")
    monkeypatch.setattr(updates, "write_json", lambda path, value: False)
    monkeypatch.setattr(tools, "_unsaved", {})
    assert pi.row("nmap")["installed"] == "7.95"
    assert not tools.overview(pi.config)["reading"]


def test_looking_never_goes_online(pi, monkeypatch):
    for name in ("shown", "latest_release", "latest_commit", "fetch"):
        monkeypatch.setattr(tools, name, lambda *a, **k: pytest.fail("online"))
    pi.install("nmap", "7.95-1")
    row = pi.row("nmap")
    assert (row["state"], row["label"], row["newest"]) == ("unchecked", "not checked yet", "")
    seen = tools.overview(pi.config, wait=True)
    assert seen["checked_at"] == "" and not seen["system"]["known"] and seen["updates"] == 0


# --------------------------------------------------------------------------- #
# asking for newer ones
# --------------------------------------------------------------------------- #
@pytest.fixture
def stocked(pi):
    """Three tools of the system, two others, and some packages that are not in the list."""
    pi.install("nmap", "7.95-1")
    pi.install("nmap-common", "7.95-1", source="nmap")
    pi.install("zeek-8.0-core", "1:8.0.12-0", source="zeek-8.0")
    pi.install("suricata", "1:7.0.10-1+deb13u4")
    for name in ("libc6", "linux-image-rpi-v8", "raspi-firmware"):
        pi.install(name, "1.0-1")
    pi.program("httpx", "Current Version: v1.13.0")
    pi.program("nuclei", "Nuclei Engine Version: v3.11.1")
    pi.program("cloudflared", "cloudflared version 2026.10.5")
    pi.releases = {"httpx": "1.13.1", "nuclei": "3.11.1", "cloudflared": "2026.12.2"}
    pi.policy = policy(
        nmap=("7.95-1", "7.96-1", DEBIAN), nmap_common=("7.95-1", "7.96-1", DEBIAN),
        suricata=("1:7.0.10-1+deb13u4", "1:7.0.10-1+deb13u5", DEBIAN),
        libc6=("1.0-1", "1.0-2", DEBIAN), linux_image_rpi_v8=("1.0-1", "1.0-2", DEBIAN),
        raspi_firmware=("1.0-1", "1.0-1", DEBIAN),
        **{"zeek-8.0-core": ("1:8.0.12-0", "1:8.0.12-0", ZEEK),
           "zeek-core": ("", "9.0.2-0", ZEEK)})
    return pi


def test_a_check_finds_what_is_newer(stocked, capsys):
    ok, said = tools.check(stocked.config)
    assert ok and said == ("3 tools have an update. There is a newer version of 1 that is updated "
                           "by hand.")
    row = stocked.row("nmap")
    assert (row["state"], row["installed"], row["newest"]) == ("update", "7.95", "7.96")
    assert row["newer"] and row["newest_at"]
    # nothing but the packaging is newer: then that is shown
    row = stocked.row("suricata")
    assert (row["installed"], row["newest"]) == ("7.0.10-1+deb13u4", "7.0.10-1+deb13u5")
    assert "it is restarted" in row["note"]
    assert stocked.row("httpx")["can_update"] and stocked.row("httpx")["newest"] == "1.13.1"
    assert stocked.row("nuclei")["state"] == "current"
    row = stocked.row("cloudflared")
    assert row["state"] == "manual" and row["newer"] and "cloudflared update" in row["command"]
    assert not row["can_update"]
    seen = tools.overview(stocked.config, wait=True)
    assert seen["updates"] == 3 and seen["can_update"] == ["httpx"] and seen["problems"] == []
    # the packages of a tool that has its own line are not counted again
    assert seen["system"]["names"] == ["libc6", "linux-image-rpi-v8"]
    assert (seen["system"]["waiting"], seen["system"]["kernel"]) == (2, 1)
    assert "nuclei: 3.11.1" in capsys.readouterr().out.lower()


def test_a_newer_series_is_told_and_not_offered(stocked):
    tools.check(stocked.config)
    row = stocked.row("zeek")
    assert row["state"] == "current" and "a newer series, 9.0.2" in row["note"]


def test_the_check_changes_nothing_of_the_system(stocked, tmp_path):
    tools.check(stocked.config)
    (argv,) = stocked.asked
    own = tmp_path / "data" / "state" / "updates" / "apt"
    assert argv[:2] == ["apt-get", "-q"] and argv[-1] == "update" and "sudo" not in argv
    assert f"Dir::State::lists={own}/lists" in argv and f"Dir::Cache={own}/cache" in argv


def test_what_a_silent_source_said_before_still_stands(stocked):
    tools.check(stocked.config)
    earlier = stocked.row("httpx")["newest_at"]
    stocked.releases = {}
    stocked.commit = GONE
    ok, said = tools.check(stocked.config)
    assert not ok and "Not every source answered: GitHub" in said
    row = stocked.row("httpx")
    assert (row["state"], row["newest"], row["newest_at"]) == ("update", "1.13.1", earlier)
    seen = tools.overview(stocked.config, wait=True)
    (problem,) = seen["problems"]
    assert problem["source"] == "GitHub" and "no internet" in problem["why"]
    assert problem["last_good"]


def test_one_package_source_that_does_not_answer(stocked):
    tools.check(stocked.config)
    path = updates.folder(stocked.config) / "newest.json"
    noted = json.loads(path.read_text())
    whole = noted["sources"]["apt"]["at"] = "2026-01-02T00:00:00Z"
    for name in ("nmap", "zeek"):
        noted["tools"][name]["at"] = "2026-01-01T00:00:00Z"
    path.write_text(json.dumps(noted))
    stocked.update_says = (0, f"W: Failed to fetch https://{ZEEK}/debian/dists/x/InRelease  "
                              "Could not resolve\nW: Some index files failed to download.\n")
    ok, said = tools.check(stocked.config)
    assert not ok and "the package sources of the system" in said
    assert stocked.row("zeek")["newest_at"] == "2026-01-01T00:00:00Z"
    assert stocked.row("nmap")["newest_at"] > "2026-01-01T00:00:00Z"
    (problem,) = tools.overview(stocked.config, wait=True)["problems"]
    assert problem["why"] == f"no answer from {ZEEK}" and problem["last_good"] == whole


def test_no_internet_at_all(stocked, tmp_path):
    stocked.update_says = (0, "".join(f"W: Failed to fetch https://{h}/debian/x  Could not "
                                      "resolve\n" for h in (DEBIAN, ZEEK)))
    stocked.releases, stocked.commit = {}, GONE
    stocked.config.exploitdb_path = str(tmp_path / "exploitdb")
    (tmp_path / "exploitdb" / ".git").mkdir(parents=True)
    ok, said = tools.check(stocked.config)
    assert not ok and said == "No source could be reached. What was known before still stands."
    seen = tools.overview(stocked.config, wait=True)
    assert [p["source"] for p in seen["problems"]][:2] == ["the package sources of the system",
                                                           "GitHub"]
    assert stocked.row("nmap")["state"] == "unchecked"


def test_a_check_that_is_cut_short_keeps_what_it_has(stocked, monkeypatch):
    def killed(tool):
        raise KeyboardInterrupt
    monkeypatch.setattr(tools, "latest_release", killed)
    with pytest.raises(KeyboardInterrupt):
        tools.check(stocked.config)
    assert stocked.row("nmap")["state"] == "update"


@pytest.mark.parametrize("error, words", [
    (httpx.ConnectError("[Errno -2] Name or service not known"), "perhaps there is no internet"),
    (httpx.ReadTimeout("x"), "did not answer in time"),
    (403, "no more questions"), (429, "no more questions"), (404, "does not know this address"),
    (502, r"reports an error \(502\)")])
def test_a_website_that_fails_is_explained(monkeypatch, error, words):
    if isinstance(error, int):
        request = httpx.Request("GET", "https://api.github.com/x")
        error = httpx.HTTPStatusError("x", request=request,
                                      response=httpx.Response(error, request=request))
    asked = []

    def fail(url, **how):
        asked.append(how["headers"]["User-Agent"])
        raise error
    monkeypatch.setattr("core.vuln.sync.fetch_http", fail)
    with pytest.raises(tools.Unreachable, match=words):
        tools.latest_release(BY_NAME["httpx"])
    assert asked == [tools.USER_AGENT] and "sentinel" not in tools.USER_AGENT.lower()


@pytest.mark.parametrize("said", [b"<html>Sign in</html>", b"[]", b"{}", b'{"tag_name": "nightly"}',
                                  b'{"tag_name": null}'])
def test_an_answer_that_is_no_answer(monkeypatch, said):
    monkeypatch.setattr("core.vuln.sync.fetch_http", lambda url, **how: said)
    with pytest.raises(tools.Unreachable):
        tools.latest_release(BY_NAME["httpx"])
    with pytest.raises(tools.Unreachable):
        tools.latest_commit(BY_NAME["exploitdb"])


def test_the_answers_of_the_websites(monkeypatch):
    answers = {
        "https://api.github.com/repos/projectdiscovery/httpx/releases/latest": {
            "tag_name": "v1.13.1", "assets": [{"name": "a.zip", "size": 5,
                                              "browser_download_url": "https://x/a.zip"}]},
        BY_NAME["exploitdb"].api: {"id": "b" * 40,
                                   "committed_date": "2026-12-24T14:31:06.000+01:00"}}
    monkeypatch.setattr("core.vuln.sync.fetch_http",
                        lambda url, **how: json.dumps(answers[url]).encode())
    assert tools.latest_release(BY_NAME["httpx"]) == {
        "version": "1.13.1", "assets": {"a.zip": {"url": "https://x/a.zip", "size": 5}}}
    assert tools.latest_commit(BY_NAME["exploitdb"]) == {"id": "b" * 40,
                                                        "at": "2026-12-24T13:31:06Z"}


# --------------------------------------------------------------------------- #
# what the page may offer
# --------------------------------------------------------------------------- #
def test_a_tool_of_the_system_can_be_updated_when_root_allows_it(stocked, monkeypatch):
    tools.check(stocked.config)
    assert "needs root" in stocked.row("nmap")["why_not"]
    assert "needs root" in tools.overview(stocked.config, wait=True)["permission"]["why"]
    monkeypatch.setattr(updates, "permission", lambda **how: updates.Permission(True))
    row = stocked.row("nmap")
    assert row["can_update"] and row["why_not"] == ""
    assert tools.overview(stocked.config, wait=True)["can_update"] == ["nmap", "suricata", "httpx"]


def test_a_folder_that_is_not_ours(stocked, monkeypatch):
    tools.check(stocked.config)
    monkeypatch.setattr(tools.os, "access", lambda path, how: not Path(path).is_dir())
    row = stocked.row("httpx")
    assert not row["can_update"] and "does not belong to the user" in row["why_not"]


def test_the_page_learns_what_is_in_the_way(stocked):
    with readiness.run_lock(stocked.config, "quick_recon", ""):
        assert "A scan is running" in tools.overview(stocked.config, wait=True)["refusal"]
    seen = tools.overview(stocked.config, wait=True)
    assert seen["refusal"] == "" and seen["jobs"] == {"update": None, "check": None}
    assert seen["libraries"] == [{"name": "x", "version": "1"}]
    json.dumps(seen)                                               # a route can send it as it is


# --------------------------------------------------------------------------- #
# the command line
# --------------------------------------------------------------------------- #
@pytest.fixture
def shell(stocked, monkeypatch):
    monkeypatch.setattr(cli, "_config", lambda: stocked.config)
    monkeypatch.setattr(cli.Config, "from_env", classmethod(lambda cls: stocked.config))
    monkeypatch.setattr(cli, "setup_logging", lambda **how: None)
    return stocked


def test_the_command_lists_and_checks(shell, capsys):
    assert cli.main(["tools"]) == 0
    out = capsys.readouterr().out
    assert "nmap" in out and "not checked yet" in out and "sentinel tools --check" in out
    assert cli.main(["tools", "--check"]) == 0
    assert "3 tools have an update." in capsys.readouterr().out
    assert updates.view(shell.config, "check")["state"] == "done"
    assert cli.main(["tools"]) == 0
    out = capsys.readouterr().out
    assert "update available: 7.96" in out and "kernel or firmware: 1" in out
    shell.releases = {}
    assert cli.main(["tools", "--check"]) == 1


def test_the_command_refuses(shell, monkeypatch, capsys):
    assert cli.main(["tools", "--update", "nmap", "nothing"]) == 2
    assert "unknown tool: nothing" in capsys.readouterr().err
    with readiness.run_lock(shell.config, "quick_recon", ""):
        assert cli.main(["tools", "--update", "nmap"]) == cli.EXIT_BUSY
    assert "error: A scan is running" in capsys.readouterr().err
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["tools", "--check"]) == 2
    assert "without sudo" in capsys.readouterr().err


def test_the_command_updates_what_is_named(shell, monkeypatch, capsys):
    from core import tool_update
    named = []

    def update(config, now, names):
        named.append(names)
        now.end(names != ["nmap"], "The end.")
        return names != ["nmap"]
    monkeypatch.setattr(tool_update, "update", update)
    assert cli.main(["tools", "--update", "all"]) == 0
    assert cli.main(["tools", "--update", "nmap"]) == 1
    assert named == [["all"], ["nmap"]] and "The end." in capsys.readouterr().out
