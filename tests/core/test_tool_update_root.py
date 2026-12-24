# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The one part of the updates that runs as root (deploy/sentinel-tool-update), with its unit and
the rule that lets the dashboard start it. Here it runs as an ordinary user in a made-up system:
folders of the test, and little scripts in place of apt, dpkg and systemctl.
"""
from __future__ import annotations

import configparser
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import tools
from core.tool_list import BY_NAME, TOOLS

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
PROGRAM = DEPLOY / "sentinel-tool-update"
UNIT = DEPLOY / "systemd" / "sentinel-tool-update@.service"
RULES = DEPLOY / "polkit" / "51-sentinel-tool-update.rules"

APT = """
echo "apt-get $@" >> asked
case " $* " in
  *" -s "*) cat plan; exit $(cat plan_code);;
  *" update "*) cat update_says; exit 0;;
esac
. ./install
"""
FAKES = {
    "apt-get": APT,
    "apt-mark": 'echo "apt-mark $@" >> asked\n[ "$1" = showauto ] && cat auto\nexit 0',
    "dpkg-query": "cat packages",
    "dpkg": """
case "$1" in
  --print-architecture) echo arm64;;
  --audit) cat audit;;
  -L) cat "files-$2" 2>/dev/null;;
  *) echo "dpkg $@" >> asked; [ -e broken ] && { echo "dpkg: error: it is broken"; exit 1; }
     : > audit;;
esac""",
    "systemctl": """
case "$1" in
  is-active) [ -e "active-$3" ];;
  start) echo "systemctl $@" >> asked; touch "active-$2";;
  stop) echo "systemctl $@" >> asked; rm "active-$2";;
esac""",
    # never started; the suite's guard takes a package of that name for the program
    "nmap": "exit 1", "suricata": "exit 1", "kismet": "exit 1",
}


@pytest.fixture
def root(tmp_path, monkeypatch):
    loader = importlib.machinery.SourceFileLoader("sentinel_tool_update", str(PROGRAM))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    program = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(program)
    world, bin_ = tmp_path / "world", tmp_path / "bin"
    for folder in (world, bin_, tmp_path / "dpkg" / "updates"):
        folder.mkdir(parents=True)
    for name, does in FAKES.items():
        (bin_ / name).write_text(f"#!/bin/sh\ncd {world}\n{does}\n")
        (bin_ / name).chmod(0o755)
    monkeypatch.setattr(program, "ENV", {**program.ENV, "PATH": f"{bin_}:/usr/bin:/bin"})
    monkeypatch.setattr(program, "RUN", tmp_path / "run")
    monkeypatch.setattr(program, "STATE", tmp_path / "state")
    monkeypatch.setattr(program, "DPKG", tmp_path / "dpkg")
    monkeypatch.setattr(program, "RIGHTS", "user.capability")     # root alone may set the real one
    monkeypatch.setattr(program.os, "geteuid", lambda: 0)
    monkeypatch.setattr(program.time, "sleep", lambda s: None)

    def write(**files):
        for name, text in files.items():
            (world / name).write_text(text)
    write(packages="nmap\t7.95-1\tinstalled\tnmap\nnmap-common\t7.95-1\tinstalled\tnmap\n"
                   "suricata\t1:7.0.10-1\tinstalled\tsuricata\nlibc6\t2.41\tinstalled\tglibc\n"
                   "iw\t6.9\tconfig-files\tiw\n",
          plan="Inst nmap [7.95-1] (7.96-1 x [arm64])\nInst nmap-common [7.95-1] (7.96-1 x [all])\n"
               "Conf nmap (7.96-1 x [arm64])\n",
          plan_code="0", update_says="Hit:1 https://x.example.org trixie\n", audit="",
          auto="nmap-common\n", install="echo Unpacking; sed -i 's/7.95-1/7.96-1/' packages",
          asked="")

    def run(*argv):
        code = program.main(list(argv))
        path = program.RUN / f"{argv[0]}.json" if argv else None
        return code, json.loads(path.read_text()) if path and path.exists() else None
    return SimpleNamespace(
        run=run, write=write, world=world, program=program, state=program.STATE,
        asked=lambda: (world / "asked").read_text().splitlines(),
        installs=lambda: [a for a in (world / "asked").read_text().splitlines()
                          if a.startswith("apt-get -y")])


# --------------------------------------------------------------------------- #
# who may ask for what
# --------------------------------------------------------------------------- #
def test_its_list_is_that_of_the_page(root):
    ours = {t.name: (t.sources, (t.service,) if t.service else ()) for t in TOOLS
            if t.kind == "apt"}
    assert root.program.TOOLS == ours
    for name, tool in BY_NAME.items():
        if tool.kind != "apt" and tool.packages:
            assert root.program.NEVER.match(tool.packages[0]) or name == "hostapd"


@pytest.mark.parametrize("argv", [
    (), ("",), ("nothing",), ("nmap", "zeek"), ("nmap ",), ("--help",), ("../nmap",),
    ("hostapd",), ("network-manager",), ("-o", "x"), ("nmap\n",)])
def test_nothing_but_a_name_from_the_list(root, argv, capsys):
    assert root.program.main(list(argv)) == 2
    assert root.asked() == [] and "one name, please" in capsys.readouterr().err


def test_only_root(root, monkeypatch, capsys):
    monkeypatch.setattr(root.program.os, "geteuid", lambda: 1000)
    assert root.run("nmap") == (2, None) and "only root" in capsys.readouterr().err


def test_the_question_whether_it_may_run_does_nothing(root):
    assert root.run("check") == (0, None)
    assert not root.program.RUN.exists() and not root.state.exists() and root.asked() == []


def test_as_a_program_it_starts_without_anything_of_ours(tmp_path):
    """-I: no module from a folder that somebody else can write, no PYTHONPATH."""
    assert PROGRAM.read_text().splitlines()[0] == "#!/usr/bin/python3 -I"
    assert os.access(PROGRAM, os.X_OK)
    (tmp_path / "json.py").write_text("raise SystemExit(47)")
    done = subprocess.run([str(PROGRAM), "nothing"], cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(tmp_path)})
    assert done.returncode == 2 and "one name, please" in done.stderr
    imports = re.findall(r"^\s*(?:import|from) (\w+)", PROGRAM.read_text(), re.M)
    assert set(imports) <= set(sys.stdlib_module_names)


# --------------------------------------------------------------------------- #
# an update
# --------------------------------------------------------------------------- #
def test_an_update(root):
    code, said = root.run("nmap")
    assert code == 0 and said["ok"] and said["message"] == "Updated."
    assert (said["from"], said["to"]) == ("7.95-1", "7.96-1")
    assert said["started_at"] <= said["finished_at"]
    (install,) = root.installs()
    for word in ("--only-upgrade", "--no-remove", "Dpkg::Options::=--force-confold",
                 "Dpkg::Options::=--force-confdef", "APT::Get::AllowUnauthenticated=false",
                 "APT::Get::AutomaticRemove=false", f"Dir::State::lists={root.state}/lists"):
        assert word in install.split()
    assert install.endswith("-- nmap nmap-common")                 # and nothing else of the system
    assert "apt-mark auto nmap-common" in root.asked()             # as it was before
    log = (root.program.RUN / "nmap.log").read_text()
    assert "Unpacking" in log and log.endswith("Updated.\n")
    for name in ("nmap.json", "nmap.log"):
        assert stat.S_IMODE((root.program.RUN / name).stat().st_mode) == 0o644


def test_a_tool_of_many_packages_is_updated_as_a_whole(root):
    root.write(packages="kismet\t1\tinstalled\tkismet\nkismet-core\t1\tinstalled\tkismet-core\n"
                        "kis\t1\tinstalled\tkis\nother\t1\tinstalled\tlibkismet\n")
    root.run("kismet")
    assert root.installs()[0].endswith("-- kismet kismet-core")


def test_what_the_tool_needs_is_named(root):
    root.write(plan="Inst nmap [7.95-1] (7.96-1 x)\nInst libpcap0.8t64 [1] (2 x)\n")
    assert root.run("nmap")[1]["message"] == "Updated, with 1 package that it needs."


def test_nothing_newer(root):
    root.write(plan="")
    code, said = root.run("nmap")
    assert code == 0 and said["message"] == "There is nothing newer." and root.installs() == []


def test_without_internet_nothing_newer_is_not_claimed(root):
    root.write(plan="",
               update_says="W: Failed to fetch https://x.example.org/  Could not resolve\n")
    code, said = root.run("nmap")
    assert code == 1 and "not all of them can be reached" in said["message"]


def test_several_tools_in_a_row_fetch_the_lists_once(root):
    root.run("nmap")
    root.run("suricata")
    assert sum(a.endswith(" update") for a in root.asked()) == 1


def test_a_tool_that_is_not_installed_is_not_installed_now(root):
    for name in ("zeek", "iw"):                                    # iw: only its settings are left
        code, said = root.run(name)
        assert code == 2 and "not installed" in said["message"]
    assert root.installs() == []


@pytest.mark.parametrize("package", [
    "linux-image-rpi-v8", "linux-headers-rpi-v8", "raspi-firmware", "firmware-realtek",
    "rpi-eeprom", "network-manager", "wpasupplicant", "openssh-server", "tailscale",
    "bluez-firmware", "initramfs-tools"])
def test_never_the_kernel_or_the_connection(root, package):
    root.write(plan=f"Inst nmap [1] (2 x)\nInst {package}:arm64 [1] (2 x)\n")
    code, said = root.run("nmap")
    assert code == 2 and package in said["message"] and root.installs() == []


def test_nothing_is_removed_for_it(root):
    root.write(plan="Remv bettercap [1]\nInst nmap [1] (2 x)\n")
    code, said = root.run("nmap")
    assert code == 2 and "remove other packages" in said["message"] and root.installs() == []


def test_the_reason_of_the_package_manager(root):
    root.write(plan="E: Unable to correct problems, you have held broken packages.\n",
               plan_code="100")
    code, said = root.run("nmap")
    assert code == 1 and "held broken packages" in said["message"]
    root.write(plan="Inst nmap [1] (2 x)\n", plan_code="0",
               install="echo 'E: Sub-process /usr/bin/dpkg returned an error code (1)'; exit 100")
    code, said = root.run("nmap")
    assert code == 1 and "Sub-process" in said["message"]
    assert any(a.startswith("dpkg") and a.endswith("--configure -a") for a in root.asked())


def test_a_full_disk(root, monkeypatch):
    monkeypatch.setattr(root.program.shutil, "disk_usage", lambda path: SimpleNamespace(free=1))
    code, said = root.run("nmap")
    assert code == 2 and "too full" in said["message"] and root.installs() == []


def test_two_at_a_time(root, capsys):
    root.program.RUN.mkdir()
    with open(root.program.RUN / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert root.run("nmap") == (3, None)
    assert root.asked() == [] and "another update" in capsys.readouterr().err


def test_a_surprise_is_reported_too(root, monkeypatch):
    monkeypatch.setattr(root.program, "plan", lambda *a: 1 / 0)
    code, said = root.run("nmap")
    assert code == 1 and "ZeroDivisionError" in said["message"] and said["finished_at"]


# --------------------------------------------------------------------------- #
# cut short
# --------------------------------------------------------------------------- #
def test_what_was_cut_short_is_finished_first(root):
    root.write(audit="The following packages are only half configured\n nmap\n")
    code, _said = root.run("nmap")
    asked = root.asked()
    first = next(i for i, a in enumerate(asked) if a.endswith("--configure -a"))
    assert code == 0 and "--force-confold" in asked[first]
    assert first < next(i for i, a in enumerate(asked) if a.startswith("apt-get"))


def test_what_cannot_be_finished_stops_the_update(root):
    root.write(audit="half\n", broken="")
    code, said = root.run("nmap")
    assert code == 1 and "cannot be finished: dpkg: error: it is broken" in said["message"]
    assert root.installs() == []


# --------------------------------------------------------------------------- #
# the right to capture without root, and services
# --------------------------------------------------------------------------- #
@pytest.fixture
def suricata(root, tmp_path):
    """A program with rights; its new version comes without them, as dpkg delivers it."""
    path = tmp_path / "suricata"
    path.write_text("old")
    path.chmod(0o750)
    try:
        os.setxattr(path, "user.capability", b"\x01\x02")
    except OSError:
        pytest.skip("this file system keeps no attributes")
    other = tmp_path / "other"
    other.write_text("x")
    replace = f"rm {path}; echo new > {path}; chmod 755 {path}"
    root.write(**{"files-suricata": f"{tmp_path}\n{path}\n{other}\n/no/such/file\n"},
               plan="Inst suricata [1:7.0.10-1] (1:7.0.11-1 x)\n", install=replace)
    return SimpleNamespace(path=path, other=other, replace=replace,
                           rights=lambda: "user.capability" in os.listxattr(path))


def test_rights_survive_the_update(root, suricata):
    code, _said = root.run("suricata")
    assert code == 0 and suricata.path.read_text() == "new\n"
    assert os.getxattr(suricata.path, "user.capability") == b"\x01\x02"
    assert stat.S_IMODE(suricata.path.stat().st_mode) == 0o750
    assert os.listxattr(suricata.other) == [] and not (root.state / "rights.json").exists()


def test_rights_that_the_package_gives_are_left_alone(root, suricata):
    gives = f'import os; os.setxattr("{suricata.path}", "user.capability", b"9")'
    root.write(install=f"{suricata.replace}\npython3 -c '{gives}'")
    assert root.run("suricata")[0] == 0
    assert os.getxattr(suricata.path, "user.capability") == b"9"


def test_rights_come_back_after_a_failed_installation(root, suricata):
    root.write(install=suricata.replace + "; exit 100")
    assert root.run("suricata")[0] == 1 and suricata.rights()


def test_rights_come_back_after_a_power_cut(root, suricata, monkeypatch):
    class PowerCut(BaseException):
        pass
    real = root.program.do

    def do(*argv):
        said = real(*argv)
        if "-y" in argv:
            raise PowerCut
        return said
    monkeypatch.setattr(root.program, "do", do)
    with monkeypatch.context() as m:
        m.setattr(root.program, "give_back_rights", lambda: None)
        with pytest.raises(PowerCut):
            root.program.main(["suricata"])
    assert not suricata.rights() and (root.state / "rights.json").exists()
    monkeypatch.setattr(root.program, "do", real)
    assert root.run("nmap")[0] == 0 and suricata.rights()          # with whatever comes next


def test_no_link_is_followed_for_rights(root, suricata, tmp_path):
    target = tmp_path / "target"
    target.write_text("x")
    root.write(install=f"rm {suricata.path}; ln -s {target} {suricata.path}")
    assert root.run("suricata")[0] == 0
    assert os.listxattr(target) == []


@pytest.mark.parametrize("ran, after, does", [
    (True, "rm -f active-suricata.service", ["systemctl start suricata.service"]),
    (False, "touch active-suricata.service", ["systemctl stop suricata.service"]),
    (True, ":", []), (False, ":", [])])
def test_a_service_is_afterwards_as_it_was(root, ran, after, does):
    if ran:
        root.write(**{"active-suricata.service": ""})
    root.write(plan="Inst suricata [1] (2 x)\n", install=after)
    assert root.run("suricata")[0] == 0
    assert [a for a in root.asked() if a.startswith("systemctl")] == does
    assert (root.world / "active-suricata.service").exists() == ran


# --------------------------------------------------------------------------- #
# the unit and the rule
# --------------------------------------------------------------------------- #
def test_the_unit():
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str
    unit.read_string(UNIT.read_text(encoding="utf-8"))
    service = unit["Service"]
    assert service["ExecStart"] == "/usr/local/libexec/sentinel-tool-update %i"
    assert service["Type"] == "oneshot" and service["RuntimeDirectoryPreserve"] == "yes"
    assert service["RuntimeDirectory"] == service["StateDirectory"] == "sentinel-tool-update"
    assert "User" not in service and "Install" not in unit         # started on request only


def test_the_program_and_the_page_mean_the_same_places(monkeypatch):
    text = PROGRAM.read_text(encoding="utf-8")
    source = (DEPLOY.parent / "core" / "updates.py").read_text(encoding="utf-8")
    assert 'RUN = Path("/run/sentinel-tool-update")' in text
    assert 'ROOT_RUN = Path("/run/sentinel-tool-update")' in source
    assert 'ROOT_PROGRAM = Path("/usr/local/libexec/sentinel-tool-update")' in source
    assert tools._KERNEL.pattern.split("|")[0] in text


ASK = """
const rules = [];
const polkit = {Result: {YES: "yes", NOT_HANDLED: "not handled"}, addRule: f => rules.push(f)};
%s
const [subject, id, details] = JSON.parse(process.argv[1]);
console.log(rules.map(f => f({id: id, lookup: key => details[key]}, subject)).join());
"""


def _may(subject=None, id="org.freedesktop.systemd1.manage-units", verb="start",
         unit="sentinel-tool-update@nmap.service"):
    subject = {"system_unit": "sentinel-dashboard.service", "user": "sentinel", **(subject or {})}
    asked = json.dumps([subject, id, {"verb": verb, "unit": unit}])
    done = subprocess.run(["node", "-e", ASK % RULES.read_text(encoding="utf-8"), asked],
                          capture_output=True, text=True, check=True)
    return done.stdout.strip() == "yes"


@pytest.mark.skipif(tools.which("node") is None, reason="needs node to read the rule")
def test_the_rule_allows_this_and_nothing_else():
    assert _may() and _may(unit="sentinel-tool-update@aircrack-ng.service")
    for other in ({"subject": {"system_unit": "sentinel-panel.service"}},
                  {"subject": {"system_unit": ""}}, {"subject": {"user": "somebody"}},
                  {"id": "org.freedesktop.systemd1.manage-unit-files"},
                  {"verb": "stop"}, {"verb": "restart"}, {"verb": None}, {"unit": None},
                  {"unit": "ssh.service"}, {"unit": "sentinel-tool-update@.service"},
                  {"unit": "x-sentinel-tool-update@nmap.service"},
                  {"unit": "sentinel-tool-update@nmap.service.service"},
                  {"unit": "sentinel-tool-update@../x.service"},
                  {"unit": "sentinel-tool-update@nmap.service\n"}):
        assert not _may(**other), other
