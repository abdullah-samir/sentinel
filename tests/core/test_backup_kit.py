# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""deploy/backup.sh --small, deploy/install.sh and deploy/publish-backup.sh.

A make-believe appliance is saved, and put back on a make-believe fresh Pi: a folder in
place of /, and commands that only write down that they were called. Nothing here touches the
system, the network or GitHub.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import pty
import re
import shutil
import sqlite3
import stat
import subprocess
import threading

import pytest

from tests.core.test_cli_v5 import REPO, SECRETS, Pi, _write, pi  # noqa: F401 - a fixture

INSTALL = REPO / "deploy" / "install.sh"
PUBLISH = REPO / "deploy" / "publish-backup.sh"
GUIDE = REPO / "deploy" / "RESTORE.md"
CODE = "https://github.com/abdullah-samir/sentinel"
TOKEN = "ghp_" + "a1B2" * 9                                   # the form of one, and no more

ROUTER = "[connection]\nid=home\ntype=wifi\n[wifi]\nssid=NET-ROUTER\n[ipv4]\nmethod=auto\n"
FIXED = "[connection]\nid=lab\ntype=wifi\n[wifi]\nssid=NET-FIXED\n[ipv4]\nmethod=manual\n"
HOTSPOT = "[connection]\nid=sentinel-ap\ntype=wifi\n[wifi]\nssid=NET-OWN\n[ipv4]\nmethod=shared\n"

pytestmark = [
    pytest.mark.skipif(os.geteuid() == 0, reason="the stand-ins are for an ordinary user"),
    pytest.mark.skipif(shutil.which("zstd") is None, reason="zstd is not installed"),
]


@pytest.fixture
def old(pi):                                                             # noqa: F811
    """The appliance of the backup tests, and what a whole system has on top of it."""
    root = pi.etc.parent
    ours = {"pyproject.toml": "", "deploy/sentinel.env.example": "SENTINEL_DASH_READONLY=0\n",
            "deploy/sudoers.d/sentinel-wifi": "rule\n",
            "deploy/systemd/sentinel-dashboard.service": "[Service]\n",
            "deploy/systemd/sentinel-panel.service": "[Service]\n",
            "deploy/systemd/sentinel-feeds.timer": "[Timer]\n",
            "deploy/systemd/sentinel-tripwire.service": "[Service]\n",
            "deploy/systemd/sentinel-witness.socket": "[Socket]\n",
            "deploy/systemd/sentinel-witness@.service":
                "[Service]\nExecStart=/usr/local/libexec/sentinel-witness\n",
            "deploy/sentinel-witness": "it counts\n",
            "deploy/systemd/sentinel-stick.service":
                "[Service]\nExecStart=/usr/local/libexec/sentinel-stick\n",
            "deploy/sentinel-stick": "it loads a driver\n",
            "deploy/stick/modprobe.d/sentinel-stick.conf": "blacklist some_driver\n",
            "deploy/stick/udev/rules.d/90-sentinel-stick.rules": "a rule\n",
            "deploy/systemd/sentinel-ear-kit.socket": "[Socket]\n",
            "deploy/systemd/sentinel-ear-kit@.service":
                "[Service]\nExecStart=/usr/local/libexec/sentinel-ear-kit\n",
            "deploy/sentinel-ear-kit": "it writes an ear\n",
            "deploy/sysctl/60-sentinel-lan.conf": "port 80\n",
            "deploy/polkit/50-panel.rules": "may restart\n"}
    for name, text in ours.items():
        _write(pi.repo / name, text)
    pi.git("add", *ours)
    pi.git("commit", "-q", "--amend", "-m", "never pushed")
    _write(pi.repo / "data" / "state" / "updates" / "lists" / "Packages", "of today")
    _write(pi.repo / "data" / "state" / "wifi_choice.json", "{}")
    _write(pi.repo / "data" / "logs" / "claude.log", "key sk-ant-" + "x1Y2" * 8)
    _write(pi.repo / "2026-01-31-120000-a-talk.txt", "TALK-WITH-CLAUDE")
    _write(pi.repo / "data" / "logs" / "shell.log", f"git push https://{TOKEN}@github.com/x")
    _write(pi.etc / "hostname", "oldpi\n")
    _write(pi.etc / "locale.gen", "# en_US.UTF-8 UTF-8\nen_GB.UTF-8 UTF-8\n")
    _write(pi.etc / "locale.conf", "LANG=en_GB.UTF-8\n")
    (pi.etc / "default").mkdir()
    (pi.etc / "default" / "locale").symlink_to("../locale.conf")             # as Debian 13 has it
    _write(pi.etc / "systemd" / "system" / "sentinel-panel.service", "[Service]\n")
    _write(pi.etc / "systemd" / "system" / "sentinel-panel.service.d" / "override.conf", "own\n")
    _write(pi.etc / "udev" / "rules.d" / "99-own.rules", "own\n")
    _write(pi.etc / "udev" / "rules.d" / "50-packaged.rules", "packaged\n")
    (pi.etc / "localtime").symlink_to("/usr/share/zoneinfo/Africa/Cairo")
    networks = pi.etc / "NetworkManager" / "system-connections"
    for name, text in (("home", ROUTER), ("lab", FIXED), ("sentinel-ap", HOTSPOT)):
        _write(networks / f"NET-{name}.nmconnection", text)
    _write(root / "boot" / "firmware" / "config.txt", "arm_boost=1\ndtparam=spi=on\n")
    _write(root / "boot" / "firmware" / "cmdline.txt",
           "root=PARTUUID=1 rootwait cfg80211.ieee80211_regdom=EG\n")
    _write(pi.etc / "systemd" / "system" / "cloudflared.service", "[Service]\n")
    (root / "var" / "spool" / "cron" / "crontabs").mkdir(parents=True)
    driver = root / "usr" / "src" / "wifi-1.0"
    _write(driver / "dkms.conf", 'PACKAGE_NAME="wifi"\nPACKAGE_VERSION="1.0"\n')
    _write(driver / "main.c", "source\n")
    _write(driver / "main.o", "compiled\n")
    _write(root / "usr" / "local" / "bin" / "mana", "#!/bin/sh\n")
    _write(root / "usr" / "local" / "bin" / "cloudflared", "a download")
    _write(pi.home / ".bashrc", "alias s=sentinel\n")
    _write(pi.home / ".gitconfig", f'[url "https://me:{TOKEN}@github.com"]\n')
    _write(pi.home / ".ssh" / "id_ed25519", "PRIVATE")
    _write(pi.home / ".ssh" / "authorized_keys", "ssh-ed25519 AAAA me\n")
    _write(pi.home / ".claude" / ".credentials.json", "SIGN-IN")
    _write(pi.home / "pentest-tools" / "mana.o", "compiled")
    pi.command("dpkg", '[ "$1" != -S ] || { shift; for f; do case "$f" in *packaged*) '
                       'echo "some-package: $f" ;; esac; done; exit 1; }')
    pi.command("apt-mark", "printf 'nmap\\nhashcat\\nlong-gone\\n'")
    pi.command("systemctl", "printf 'sentinel-dashboard.service enabled enabled\\n"
                            "cloudflared.service enabled enabled\\n"
                            "sentinel-feeds.timer disabled enabled\\n'")
    # databases in use: what is in them is partly in the -wal file
    pi.db = sqlite3.connect(pi.repo / "data" / "state" / "kb.sqlite")
    pi.db.execute("PRAGMA journal_mode=WAL")
    pi.db.execute("CREATE TABLE facts (n INTEGER)")
    pi.db.executemany("INSERT INTO facts VALUES (?)", [(n,) for n in range(500)])
    pi.db.commit()
    pi.db.execute("INSERT INTO facts VALUES (-1)")            # begun, and not finished
    yield pi
    pi.db.close()


def _unpack(archive, to):
    to.mkdir()
    subprocess.run(["tar", "--zstd", "-xf", str(archive), "-C", str(to)], check=True, timeout=60)
    (top,) = to.iterdir()
    return top


# --------------------------------------------------------------------------- #
# the small backup
# --------------------------------------------------------------------------- #
def test_the_small_backup_has_what_nobody_can_download(old):
    rc, said = old.backup("--small")
    # Only an administrator can read the cron table of root, and there is no sudo here.
    assert rc == 1 and re.findall(r"(?m)^    - (.*)$", said.split("Left out")[0]) == [
        "the cron table of root, if it has one (run this with sudo)"], said
    archive = old.archive()
    assert re.fullmatch(r"sentinel-backup-testpi-\d{8}-\d{4}-small\.tar\.zst", archive.name)
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    top = _unpack(archive, old.tmp / "new")
    have = {str(p.relative_to(top)) for p in top.rglob("*") if not p.is_dir()}

    assert {"repo/sentinel.bundle", "repo-ignored/data/dashboard.json", "pentest-tools/mana",
            "repo-ignored/data/results/a run (1).json", "system/etc/hostname",
            "system/etc/default/locale", "system/etc/udev/rules.d/99-own.rules",
            "system/boot/config.txt", "system/dkms/wifi-1.0/main.c", "system/local-bin/mana",
            "system/network/system-connections/NET-home.nmconnection", "home/.bashrc",
            "home/.ssh/authorized_keys", "MANIFEST/packages-manual.txt"} <= have
    settings = (top / "MANIFEST" / "settings.txt").read_text()
    assert "timezone:  Africa/Cairo" in settings and "wifi:      EG" in settings
    assert "sentinel-feeds.timer\tdisabled" in (top / "MANIFEST" / "units.txt").read_text()

    # what is downloaded or compiled again, and what belongs to a package
    for gone in ("/tools/", "vuln.sqlite", "local-bin/cloudflared", "main.o", "mana.o",
                 "50-packaged", "/state/updates/", "wifi_choice"):
        assert not [f for f in have if gone in f"/{f}" and not f.startswith("tunnel/")], gone
    # sign-ins, and what is nobody else's business
    text = "".join((top / f).read_text(errors="replace") for f in have if (top / f).is_file()
                   and not f.endswith((".bundle", ".sqlite")))
    assert not any(s in text for s in ("PRIVATE", "SIGN-IN", "TALK-WITH-CLAUDE", TOKEN, "sk-ant-"))
    for name in ("shell.log", "claude.log", ".gitconfig", "id_ed25519", "Claude", "pd-tools"):
        assert name in said.split("Left out on purpose:")[1], name


MADE = ("settings.json", "places.json", "outposts.json", "motion-watch.json", "motion-teach.json",
        "motion-place.json", "motion-records.json", "rooms.json", "motion-stands.json", "motion-more.json",
        "air/oven-20260101-a1b2c3.json")                        # by a person
HOME = ("floor-plan.json", "floor-plan.last.json", "walks/w1a2b3c.json", "walks/draft.json")   # too, but not for everybody
NOTED = ("guard.json", "proof.json", "jam.json", "reach.json", "notices.json", "events.jsonl",
         "diary.jsonl.1", "radar/day-2027-01-15.jsonl", "radar/saved/20270115-080000-4f3a.json.gz",
         "learned/0a1b2c3d4e5f6071.npz", "motion-on.json", "later.json",   # one is of tomorrow
         "rooms.last.json", "rooms.damaged", "floor-plan.damaged-2027-01-15", *HOME)
ASIDE = ("device_names.damaged", "device_bonds.damaged-2027-01-15", "device_bonds.last.json")
KEPT_HERE = "air/recordings/20270115-080000-4f3a.json.gz"       # stays on the box: in no backup


def _radio(old) -> None:
    radio = old.repo / "data" / "state" / "radio"
    for name in (*MADE, *NOTED, KEPT_HERE):
        _write(radio / name, '{"lamp": {"place": "Kitchen", "at": 1.0}}')
    for name in HOME:
        _write(radio / name, '{"rooms": {"r0c4d1e": ["f1", 0, 0, 9, 7]}, "for": "NOBODY-ELSE"}')
    for name in ASIDE:
        _write(old.repo / "data" / "state" / name, '{"of": "NOBODY-ELSE"')
    _write(old.repo / "data" / "state" / "device_bonds.json", "{}")
    _write(old.repo / "data" / "state" / "esp_link" / "frames.jsonl", "{}")
    _write(old.home / "sentinel-board" / "copies" / "board.bin", "PRIVATE")


def _radio_files(top) -> set:
    state = top / "repo-ignored" / "data" / "state"
    assert not [p for p in top.rglob("*") if "sentinel-board" in p.name or p.name == "board.bin"]
    return {str(p.relative_to(state)) for d in ("radio", "esp_link") for p in (state / d).rglob("*")
            if p.is_file()}


def test_the_small_backup_has_what_a_person_told_the_radio_features(old):
    _radio(old)
    _rc, said = old.backup("--small")
    top = _unpack(old.archive(), old.tmp / "new")
    assert _radio_files(top) == {f"radio/{name}" for name in MADE}
    out = said.split("Left out on purpose:")[1]
    assert "what the radio features noted by themselves" in out
    assert "the recordings of the live picture" in out and "the records you saved" in out
    assert "the raw lines of the sensor board" in out and "sentinel-board (a copy" in out


def test_the_plan_of_the_home_is_in_no_backup_that_everybody_can_read(old):
    """Nor the walks, nor a list that was put aside because nobody could read it. The words say that they are
    missing, so nobody deletes the only one."""
    _radio(old)
    _rc, said = old.backup("--small")
    top = _unpack(old.archive(), old.tmp / "new")
    assert not [p for p in top.rglob("*") if p.is_file() and b"NOBODY-ELSE" in p.read_bytes()]
    names = {p.name for p in top.rglob("*")}
    assert not names & {"floor-plan.json", "floor-plan.last.json", "walks", *ASIDE} and "device_bonds.json" in names
    assert "the plan of the home" in said.split("Left out on purpose:")[1]
    left = next(top.rglob("left-out.txt")).read_text()
    assert "the plan of the home" in left
    paper = (REPO / "deploy" / "RESTORE.md").read_text(encoding="utf-8")
    assert "the plan of the home" in paper.split("## What a backup does not hold")[1].split("\n## ")[0]


def test_the_small_backup_has_the_switches_of_the_tripwire_and_no_case(old):
    folder = old.repo / "data" / "state" / "tripwire"
    for name in ("settings.json", "cases-20270115.jsonl", "usual.json", "listened.json", "later.json"):
        _write(folder / name, "{}")
    _rc, said = old.backup("--small")
    there = _unpack(old.archive(), old.tmp / "new") / "repo-ignored" / "data" / "state" / "tripwire"
    assert [p.name for p in there.iterdir()] == ["settings.json"]
    assert "the cases of the Tripwire" in said.split("Left out on purpose:")[1]


def test_only_the_branch_that_is_checked_out(old):
    def git(*a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-C",
                               str(old.repo), *a], check=True, capture_output=True, text=True).stdout.strip()
    here = git("symbolic-ref", "--short", "HEAD")
    git("checkout", "-q", "-b", "not-for-others")
    git("commit", "-q", "--allow-empty", "-m", "a secret of this branch")
    other = git("rev-parse", "HEAD")
    git("checkout", "-q", here)
    _rc, said = old.backup("--small", "--this-branch")
    bundle = _unpack(old.archive(), old.tmp / "new") / "repo" / "sentinel.bundle"
    heads = git("bundle", "list-heads", str(bundle))
    assert {line.split()[1] for line in heads.splitlines()} == {"HEAD", f"refs/heads/{here}"}
    assert other not in heads and "the other branches" in said


def test_the_full_backup_has_everything_of_the_radio_features(old):
    _radio(old)
    _rc, said = old.backup("--no-tools", "--no-feeds")
    to = old.tmp / "new"
    to.mkdir()
    archive, = old.archive().parent.glob("sentinel-backup-*.tar.gz")
    subprocess.run(["tar", "-xzf", str(archive), "-C", str(to)], check=True, timeout=60)
    assert _radio_files(next(to.iterdir())) == {
        "esp_link/frames.jsonl", *(f"radio/{name}" for name in (*MADE, *NOTED))}
    assert "sentinel-board (a copy" in said and "noted by themselves" not in said
    state = next(to.iterdir()) / "repo-ignored" / "data" / "state"
    assert "NOBODY-ELSE" in (state / "radio" / "floor-plan.json").read_text()
    assert all((state / name).is_file() for name in ASIDE)


def test_the_places_of_the_devices_come_back(old, new):
    _radio(old)
    old.backup("--small")
    rc, said = new.install(*BARE, "--backup", old.archive())
    assert rc == 0, said
    radio = new.repo / "data" / "state" / "radio"
    assert "Kitchen" in (radio / "places.json").read_text()
    assert stat.S_IMODE(radio.stat().st_mode) == 0o700
    assert stat.S_IMODE((radio / "places.json").stat().st_mode) == 0o600
    # The extra ears of the radar go on with the new Pi. Their keys are for nobody else to read.
    assert (radio / "outposts.json").exists()
    assert stat.S_IMODE((radio / "outposts.json").stat().st_mode) == 0o600


def test_a_token_in_unfinished_work_stays_here(old):
    _write(old.repo / "deploy" / "notes.md", f"push with {TOKEN}\n")
    rc, said = old.backup("--small")
    top = _unpack(old.archive(), old.tmp / "new")
    assert "notes.md (there is a GitHub token in it)" in said and TOKEN not in said
    assert [p.name for p in (top / "repo" / "untracked" / "deploy").iterdir()] == ["new tool.py"]


def test_a_token_in_a_changed_file_is_not_uploaded_and_said(old):
    _write(old.repo / "core" / "code.py", f"token = '{TOKEN}'\n")
    rc, said = old.backup("--small")
    top = _unpack(old.archive(), old.tmp / "new")
    assert rc == 1 and "the uncommitted changes (there is a GitHub token in them" in said
    assert not (top / "repo" / "uncommitted.patch").exists() and TOKEN not in said


def test_a_database_in_use_is_saved_whole(old):
    old.backup("--small")
    state = _unpack(old.archive(), old.tmp / "new") / "repo-ignored" / "data" / "state"
    assert not list(state.glob("*-wal")) and not list(state.glob("*-shm"))
    with sqlite3.connect(state / "kb.sqlite") as saved:
        assert saved.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert saved.execute("SELECT count(*), min(n) FROM facts").fetchone() == (500, 0)


def test_the_backup_counts_networks_and_does_not_name_them(old):
    networks = old.etc / "NetworkManager" / "system-connections"
    (networks / "NET-home.nmconnection").chmod(0)
    rc, said = old.backup("--small")
    assert rc == 1 and "NET-" not in said
    assert "2 saved network(s)" in said and f"- 1 saved network(s) in {networks}" in said


def test_a_backup_never_holds_the_credentials_of_the_remote(old):
    old.git("remote", "set-url", "origin", f"https://me:{TOKEN}@example.invalid/x.git")
    old.backup("--small")
    said = (_unpack(old.archive(), old.tmp / "new") / "MANIFEST" / "git-remote.txt").read_text()
    assert TOKEN not in said and "https://example.invalid/x.git" in said


# --------------------------------------------------------------------------- #
# the installation
# --------------------------------------------------------------------------- #
class NewPi:
    """A fresh Raspberry Pi OS: a folder, and commands that write down what they are told."""

    def __init__(self, tmp, remote):
        self.tmp, self.root = tmp / "fresh", tmp / "fresh" / "root"
        self.bin, self.log, self.web = (self.tmp / n for n in ("bin", "called", "web"))
        self.home = self.root / "home" / "sentinel"
        self.repo = self.home / "sentinel"
        self.etc, self.state = self.root / "etc", self.root / "var/lib/sentinel-install"
        for d in (self.bin, self.web, self.home / ".local" / "bin", self.tmp / "tmp",
                  self.etc / "systemd" / "system", self.etc / "sudoers.d",
                  self.etc / "apt" / "sources.list.d",
                  self.etc / "NetworkManager" / "system-connections",
                  self.root / "lib" / "modules" / "6.18.50+rpt-rpi-2712" / "build"):
            d.mkdir(parents=True)
        _write(self.log)
        _write(self.etc / "os-release",
               'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nVERSION_ID="13"\n')
        _write(self.etc / "hostname", "raspberrypi\n")
        _write(self.etc / "hosts", "127.0.0.1\tlocalhost\n127.0.1.1\traspberrypi\n")
        _write(self.etc / "locale.gen", "# en_GB.UTF-8 UTF-8\n")
        _write(self.etc / "default" / "locale", "")
        _write(self.root / "proc" / "device-tree" / "model", "Raspberry Pi 5 Model B\0")
        _write(self.root / "proc" / "meminfo", "MemTotal: 8000000 kB\n")
        _write(self.root / "usr/share/zoneinfo/Africa/Cairo", "x")
        _write(self.root / "boot" / "firmware" / "config.txt", "[pi5]\ndtoverlay=nospi10\n")
        _write(self.root / "boot" / "firmware" / "cmdline.txt", "root=PARTUUID=2 rootwait\n")
        _write(self.tmp / "gitconfig",
               f'[url "{remote}"]\n\tinsteadOf = {CODE}.git\n[safe]\n\tdirectory = *\n')
        for name, body in {
            "id": 'case "$1" in -u) echo 0 ;; *) echo sentinel ;; esac',
            "dpkg": 'case "$1" in --print-architecture) echo arm64 ;; esac',
            "dpkg-query": f'grep -qx "$3" {self.tmp}/installed && echo "ii "',
            "apt-cache": '[ "$2" != long-gone ]',
            "apt-get": f'''case " $* " in *" install "*)
                for p; do case "$p" in broken*) exit 100 ;; esac; done
                for p; do echo "$p" >> {self.tmp}/installed; done ;; esac''',
            "getent": f'''case "$1 $2" in "passwd "*) echo "$2:x:1:1::/home/$2:/bin/bash" ;;
                "group kismet") exit 2 ;; esac''',
            "df": 'printf "Filesystem 1M Used Available\\nx 1 1 %s\\n" "${FREE:-30000}"',
            "passwd": 'echo "sentinel P 2026-01-01"',
            "crontab": 'case " $* " in *" -l "*) exit 1 ;; esac',
            "systemctl": 'case " $* " in *" is-active "*|*" restart broken"*) exit 3 ;; esac',
            "runuser": '[ "$1" = -u ] && shift 3; exec "$@"',
            "curl": f'''to=""; url=""; code=""
                while [ $# -gt 0 ]; do case "$1" in -o) to="$2"; shift ;; -w) code=200; shift ;;
                  -C|--connect-timeout|--speed-*) shift ;; http*) url="$1" ;; esac; shift; done
                case "$url:$GITHUB_DOWN" in */releases*:1) printf "${{code:+000}}"; exit 6 ;; esac
                case "$url" in
                  http://deb.debian.org/*) [ -z "$OFFLINE" ] || exit 6
                    printf 'HTTP/1.1 200 OK\\r\\nDate: %s\\r\\n' "$(date -uR -d "${{CLOCK:-now}}")" > "$to" ;;
                  {CODE}) ;;
                  http://127.0.0.1:8000/health) printf "$code" ;;
                  *) f="{self.web}/$(basename "$url")"; [ -f "$f" ] || {{ printf "${{code:+404}}"; exit 22; }}
                    [ "$HALF:${{url##*.}}" != 1:zst ] || {{ head -c 1000 "$f" > "$to"; exit 56; }}
                    cp "$f" "$to"; printf "$code" ;;
                esac''',
            "dkms": 'case "$1" in status) ;; install) exit "${DKMS:-0}" ;; esac',
            "uname": 'echo "6.18.50+rpt-rpi-2712"',
            "debconf-set-selections": "cat > /dev/null",
            **dict.fromkeys(("chown", "usermod", "adduser", "groupadd", "visudo", "setcap",
                             "dpkg-reconfigure", "locale-gen", "depmod", "sysctl"), ""),
        }.items():
            self.command(name, body)
        # nobody but root may give a file away
        self.command("install", '''a=(); while [ $# -gt 0 ]; do
            case "$1" in -o|-g) shift ;; *) a+=("$1") ;; esac; shift; done
            exec /usr/bin/install "${a[@]}"''', shell="bash")
        self.command("getcap", "echo cap_net_raw")
        _write(self.tmp / "installed")
        # "python3 -m venv venv" makes a Python that installs nothing, and a sentinel
        self.command("python3", r'''mkdir -p venv/bin
            printf '#!/bin/sh\nexit 0\n' > venv/bin/python; cp venv/bin/python venv/bin/pip
            printf '#!/bin/sh\ncase "$1" in modules) echo "  Phase x · red.recon_nmap — Recon [available]"
              echo "  Phase x · blue.passive_intel — Zeek [unavailable: zeek not installed]" ;; esac\n' > venv/bin/sentinel
            chmod +x venv/bin/*''', where=self.home / ".local" / "bin")
        self.env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": "/nonexistent",
                    "TMPDIR": str(self.tmp / "tmp"), "SENTINEL_INSTALL_SYSROOT": str(self.root),
                    "SENTINEL_INSTALL_PAUSE": "0", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"),
                    "GIT_ALLOW_PROTOCOL": "file"}

    def command(self, name, body, where=None, shell="sh"):
        script = _write((where or self.bin) / name,
                        f'#!/bin/{shell}\necho "{name} $*" >> {self.log}\n{body}\n')
        script.chmod(0o755)

    def install(self, *args, **env):
        p = subprocess.run(["bash", str(INSTALL), *map(str, args)], env={**self.env, **env},
                           capture_output=True, text=True, timeout=120, check=False,
                           stdin=subprocess.DEVNULL, start_new_session=True)
        said = p.stdout + p.stderr
        for secret in (*SECRETS, "NET-"):
            assert secret not in said, "a secret or the name of a network was printed"
        assert list((self.tmp / "tmp").iterdir()) == [], "temporary files were left behind"
        return p.returncode, said

    @property
    def called(self):
        return self.log.read_text(encoding="utf-8")

    def networks(self):
        return sorted(p.name for p in (self.etc / "NetworkManager/system-connections").iterdir())


@pytest.fixture
def archive(old):
    old.backup("--small")
    return old.archive()


@pytest.fixture
def new(old):
    return NewPi(old.tmp, old.tmp / "remote.git")


BARE = ("--yes", "--minimal", "--no-feeds")


def test_an_appliance_comes_back(old, archive, new):
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 0 and "DONE. Everything that was chosen is installed." in said, said
    # the code: also what was never pushed, and what was in no commit
    assert new_git(new, "log", "-1", "--format=%s") == "never pushed"
    assert (new.repo / "core" / "code.py").read_text() == "one = 1\ntwo = 2\nthree = 3\n"
    assert (new.repo / "deploy" / "new tool.py").exists()
    # data and settings, as private as they were
    assert SECRETS[1] in (new.repo / "data" / "dashboard.json").read_text()
    assert (new.repo / "data" / "results" / "a run (1).json").exists()
    for f in ("data/dashboard.json", "deploy/sentinel.env"):
        assert stat.S_IMODE((new.repo / f).stat().st_mode) == 0o600
    # the system
    assert (new.etc / "hostname").read_text() == "oldpi\n"
    assert "127.0.1.1\toldpi" in (new.etc / "hosts").read_text()
    assert os.readlink(new.etc / "localtime").endswith("Africa/Cairo")
    assert re.search(r"(?m)^en_GB.UTF-8 UTF-8$", (new.etc / "locale.gen").read_text())
    assert (new.etc / "default" / "locale").read_text() == "LANG=en_GB.UTF-8\n"
    assert (new.etc / "systemd/system/sentinel-panel.service.d/override.conf").exists()
    assert (new.etc / "polkit-1" / "rules.d" / "50-panel.rules").read_text() == "may restart\n"
    boot = new.root / "boot" / "firmware"
    assert (boot / "config.txt").read_text().endswith("[all]\ndtparam=spi=on\n")
    assert (boot / "cmdline.txt").read_text() == \
        "root=PARTUUID=2 rootwait cfg80211.ieee80211_regdom=EG\n"
    assert (new.etc / "udev" / "rules.d" / "99-own.rules").exists()
    assert (new.root / "usr" / "local" / "bin" / "mana").exists()
    assert (new.home / "pentest-tools" / "mana").exists()
    # what was on is on, what was off stays off
    assert "systemctl enable sentinel-dashboard.service" in new.called
    assert "enable sentinel-feeds.timer" not in new.called
    # the tunnel was not chosen, so nothing is started that would lead to this Pi
    assert "cloudflared.service" not in new.called and "tunnel" not in said
    # nobody was asked about the networks, so none was touched; and it says so
    assert new.networks() == [] and "saved networks of the old Pi were not put back" in said


def test_a_program_of_root_comes_with_its_unit_and_its_rule(old, new):
    """The program is a copy that is root's own, renewed with the code; the rule that lets the
    dashboard start it comes only where its unit is."""
    unit = "[Service]\nExecStart=/usr/local/libexec/sentinel-tool-update %i\n"
    for name, text in {"systemd/sentinel-tool-update@.service": unit,
                       "sentinel-tool-update": "the program\n",
                       "polkit/51-sentinel-tool-update.rules": "may update\n",
                       "polkit/52-sentinel-panel-network.rules": "may reconnect\n"}.items():
        _write(old.repo / "deploy" / name, text)
    old.git("add", "deploy")
    old.git("commit", "-q", "-m", "updates")
    _write(old.etc / "systemd" / "system" / "sentinel-tool-update@.service", unit)
    old.backup("--small")
    program = new.root / "usr" / "local" / "libexec" / "sentinel-tool-update"
    rules = new.etc / "polkit-1" / "rules.d"
    for _ in range(2):
        rc, said = new.install(*BARE, "--backup", old.archive())
        assert rc == 0, said
        assert program.read_text() == "the program\n"
        assert stat.S_IMODE(program.stat().st_mode) == 0o755
        assert {p.name: p.read_text() for p in rules.iterdir()} == {
            "50-panel.rules": "may restart\n", "51-sentinel-tool-update.rules": "may update\n"}
        # as an older version of Sentinel left them; the second time puts that right
        program.write_text("an old program\n")
        (rules / "51-sentinel-tool-update.rules").write_text("an old rule\n")


def test_every_program_and_rule_of_root_is_known_to_the_installer():
    """What deploy/ brings for root: each unit finds its program there, and each rule waits for
    the unit that it speaks of. A unit without a rule has a socket: who may knock there says it."""
    units = {p.name: p.read_text() for p in (REPO / "deploy" / "systemd").glob("*.service")}
    started = {name: re.findall(r"(?m)^ExecStart=(/usr/local/libexec/\S+)", text)
               for name, text in units.items()}
    for path in sum(started.values(), []):
        assert re.fullmatch(r"/usr/local/libexec/sentinel-[a-z-]+", path)      # as install.sh reads it
        assert (REPO / "deploy" / path.rsplit("/", 1)[1]).is_file()
    script = INSTALL.read_text(encoding="utf-8")
    waits = dict(re.findall(r"(?m)^ +(\d\d)-\*\) u=(\S+) ;;", script))
    rules = {p.name[:2]: p.read_text() for p in (REPO / "deploy" / "polkit").glob("*.rules")}
    # What a socket starts needs no rule: whoever may write to the socket starts it. And the driver
    # of a stick is loaded when udev sees the stick.
    assert started.pop("sentinel-stick.service") == ["/usr/local/libexec/sentinel-stick"]
    sockets = {p.stem for p in (REPO / "deploy" / "systemd").glob("*.socket")}
    knocked = {name for name, got in started.items() if got and name.split("@")[0] in sockets}
    assert knocked == {"sentinel-measure@.service", "sentinel-witness@.service",
                       "sentinel-ear-kit@.service"}
    assert set(rules) == {"50", *waits} and len(waits) == 2
    assert {name for name, got in started.items() if got} == {*waits.values(), *knocked}
    for number, unit in waits.items():
        assert started[unit] and unit.split("@")[0].removesuffix(".service") in rules[number]


def new_git(new, *args):
    return subprocess.run(["git", *args], cwd=new.repo, env=new.env, check=True,
                          capture_output=True, text=True).stdout.strip()


def test_the_code_comes_from_the_backup_when_github_has_none(old, archive, new):
    """The repository may be private by then, or gone."""
    (old.tmp / "remote.git").rename(old.tmp / "gone.git")
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 0 and "taking the code from the backup" in said, said
    assert new_git(new, "log", "-1", "--format=%s") == "never pushed"
    assert new_git(new, "config", "remote.origin.url") == f"{CODE}.git"


@pytest.mark.parametrize("choice, there", [
    ("no", []), ("wifi", ["NET-home.nmconnection"]),
    ("all", ["NET-home.nmconnection", "NET-lab.nmconnection"])])
def test_networks_come_last_and_never_with_an_address_unasked(archive, new, choice, there):
    rc, said = new.install(*BARE, "--backup", archive, "--network", choice)
    assert rc == 0 and new.networks() == there       # never the hotspot: its service makes it
    assert ("fixed address, a VPN or a hotspot were not put back" in said) == (choice == "wifi")
    assert not re.search(r"nmcli|netplan|restart NetworkManager", new.called)
    if there:
        assert said.index("== saved networks") > said.index("== does it work?")
        for name in there:
            f = new.etc / "NetworkManager" / "system-connections" / name
            assert stat.S_IMODE(f.stat().st_mode) == 0o600


def test_a_network_that_is_known_here_stays_as_it_is(archive, new):
    mine = _write(new.etc / "NetworkManager/system-connections/mine.nmconnection", ROUTER + "# mine\n")
    new.install(*BARE, "--backup", archive, "--network", "all")
    assert new.networks() == ["NET-lab.nmconnection", "mine.nmconnection"]
    assert "# mine" in mine.read_text()


def test_a_network_with_the_file_name_of_another_is_added_too(archive, new):
    """Raspberry Pi Imager names its file the same on every Pi."""
    here = _write(new.etc / "NetworkManager/system-connections/NET-home.nmconnection",
                  ROUTER.replace("NET-ROUTER", "NET-OTHER"))
    rc, said = new.install(*BARE, "--backup", archive, "--network", "wifi")
    assert rc == 0 and "1 added" in said, said
    assert new.networks() == ["NET-home.nmconnection", "old-pi-NET-home.nmconnection"]
    assert "NET-OTHER" in here.read_text()


def test_a_foreign_hotspot_does_not_come_unasked(old, new):
    _write(old.etc / "NetworkManager/system-connections/NET-spot.nmconnection",
           HOTSPOT.replace("sentinel-ap", "mine").replace("[wifi]\n", "[wifi]\nmode=ap\n"))
    old.backup("--small")
    new.install(*BARE, "--backup", old.archive(), "--network", "wifi")
    assert new.networks() == ["NET-home.nmconnection"]


def test_python_keeps_its_versions_when_only_the_internet_is_gone(old, archive, new):
    """Else a short failure would bring other versions than those the old Pi ran with."""
    fake = new.home / ".local" / "bin" / "python3"
    fake.write_text(fake.read_text() + "\nprintf '#!/bin/sh\\necho pip $* >> "
                    f"{new.log}\\ncase \"$*\" in *-e*) exit 1 ;; esac\\n' > venv/bin/pip\n")
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 1 and "server of the Python packages does not answer" in said, said
    assert "taking the current ones" not in said


def test_again_does_no_harm(archive, new):
    """After a failure the same command is run again, perhaps days later."""
    new.install(*BARE, "--backup", archive)
    result = new.repo / "data" / "results" / "a run (1).json"
    result.write_text("changed since")
    _write(new.repo / "core" / "code.py", "my own work\n")
    _write(new.etc / "hostname", "renamed\n")
    before = new.called
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 0, said
    assert result.read_text() == "changed since"
    assert (new.repo / "core" / "code.py").read_text() == "my own work\n"
    assert " install " not in "".join(
        line for line in new.called[len(before):].splitlines(True) if line.startswith("apt-get"))


def test_a_part_added_later_undoes_nothing(archive, new):
    """The guide says that a part can be added at any time: also when the Pi was changed since."""
    assert new.install(*BARE, "--backup", archive)[0] == 0
    first = new.called
    assert "systemctl enable sentinel-dashboard.service" in first
    _write(new.etc / "hostname", "renamed\n")
    _write(new.etc / "timezone", "Etc/UTC\n")
    (new.etc / "udev" / "rules.d" / "99-own.rules").unlink()
    rc, said = new.install("--yes", "--minimal", "--with", "cloudflared", "--no-feeds",
                           "--backup", archive)
    then = new.called[len(first):]
    assert (new.etc / "hostname").read_text() == "renamed\n"
    assert (new.etc / "timezone").read_text() == "Etc/UTC\n"
    assert not (new.etc / "udev" / "rules.d" / "99-own.rules").exists()
    assert not re.search(r"systemctl (enable|disable|mask) .*sentinel-", then), then


def test_a_copy_that_was_cut_off_is_finished(old, archive, new):
    """The power goes off while the data is put back: what is there is half of it, not new data."""
    new.command("cp", 'case "$CUT $*" in 1*repo-ignored/.*) mkdir -p "$3/data"\n'
                      '  echo "{}" > "$3/data/dashboard.json"; exit 1 ;; esac\nexec /usr/bin/cp "$@"')
    rc, said = new.install(*BARE, "--backup", archive, CUT="1")
    assert rc == 1 and "data and settings: did not work" in said
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 0, said
    assert SECRETS[1] in (new.repo / "data" / "dashboard.json").read_text()
    assert (new.repo / "data" / "results" / "a run (1).json").exists()


def test_half_a_python_environment_is_made_again(archive, new):
    """Its python starts, and there is no pip in it: every later try would fail on that."""
    assert new.install(*BARE, "--backup", archive)[0] == 0
    half = new.repo / "venv" / "bin" / "python"
    half.write_text('#!/bin/sh\n[ "$1" != -m ]\n')
    before = len(new.called)
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 0 and "\npython3 -m venv venv\n" in new.called[before:], said


def test_a_full_backup_leaves_the_home_folder_to_its_owner(old, new):
    """Copying "tools/." onto it gave it the owner and the rights of that folder: root."""
    old.backup()
    new.home.chmod(0o711)
    rc, said = new.install(*BARE, "--backup", old.archive())
    assert rc == 0, said
    assert (new.home / "pd-tools" / "nuclei").exists()
    assert (new.home / ".local" / "share" / "oui.txt").exists()
    assert stat.S_IMODE(new.home.stat().st_mode) == 0o711
    assert re.search(r"(?m)^chown -R sentinel:sentinel \S+/pd-tools$", new.called)


def test_data_that_is_there_already_is_not_replaced_unasked(old, archive, new):
    _write(new.repo / "data" / "dashboard.json", '{"password_hash": "mine"}')
    subprocess.run(["cp", "-r", str(old.repo / ".git"), str(new.repo / ".git")], check=True)
    new_git(new, "checkout", "-q", "-f", "HEAD")
    rc, said = new.install(*BARE, "--backup", archive)
    assert "mine" in (new.repo / "data" / "dashboard.json").read_text()
    assert rc == 1 and "this Pi has its own" in said
    # and what belongs to that data does not come alone
    assert (new.etc / "hostname").read_text() == "raspberrypi\n"
    assert "systemctl enable" not in new.called


def _talk(new, answers, *args):
    pid, fd = pty.fork()
    if pid == 0:                                                    # pragma: no cover
        os.execvpe("bash", ["bash", str(INSTALL), *map(str, args)], new.env)
    said, seen, answers = "", 0, list(answers)
    while True:
        try:
            piece = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not piece:
            break
        said += piece
        if answers and answers[0][0] in said[seen:]:
            seen = len(said)
            os.write(fd, answers.pop(0)[1].encode())
    _, status = os.waitpid(pid, 0)
    assert answers == [], said
    return os.waitstatus_to_exitcode(status), said


def test_what_the_backup_replaces_is_put_aside_and_not_into_git(old, archive, new):
    _write(new.repo / "data" / "dashboard.json", '{"password_hash": "mine"}')
    _write(new.repo / "deploy" / "sentinel.env", "MY=own\n")
    subprocess.run(["cp", "-r", str(old.repo / ".git"), str(new.repo / ".git")], check=True)
    new_git(new, "checkout", "-q", "-f", "HEAD")
    new_git(new, "-c", "user.name=x", "-c", "user.email=x@example.invalid",
            "commit", "-q", "--allow-empty", "-m", "only here")
    rc, said = _talk(new, [("Start?", "y\n"), ("Put it aside", "y\n"), ("from the router?", "n\n"),
                           ("Restart now?", "n\n")], "--minimal", "--no-feeds", "--backup", archive)
    assert rc == 0, said
    assert "mine" not in (new.repo / "data" / "dashboard.json").read_text()
    (aside,) = new.home.glob("sentinel-before-*")
    assert "mine" in (aside / "data" / "dashboard.json").read_text()
    assert (aside / "deploy" / "sentinel.env").read_text() == "MY=own\n"
    assert stat.S_IMODE(aside.stat().st_mode) == 0o700
    assert "before" not in new_git(new, "status", "--porcelain")
    assert "only here" in new_git(new, "log", "--branches=before-restore-*", "--format=%s")


def test_a_part_that_fails_is_named_and_stops_nothing(archive, new):
    """Nothing is on the make-believe web, so no scanner can be downloaded."""
    rc, said = new.install("--yes", "--minimal", "--with", "scanners,wifi", "--no-feeds",
                           "--backup", archive)
    assert rc == 1 and "DONE, BUT NOT EVERYTHING WORKED" in said
    end = said[said.index("DONE, BUT"):]
    assert "nuclei 3.11.1 could not be downloaded" in end and "scanners: did not work" in end
    assert "does it work?" in said and "wifi: did not work" not in end
    assert (new.state / "backup").exists()                   # still needed for the next try


def test_one_bad_package_does_not_cost_the_others(old, new):
    old.command("apt-mark", "printf 'nmap\\nbroken-one\\nhashcat\\nlong-gone\\n'")
    old.backup("--small")
    rc, said = new.install("--yes", "--minimal", "--with", "old-packages", "--no-feeds",
                           "--backup", old.archive())
    assert "hashcat" in (new.tmp / "installed").read_text().split()
    assert rc == 1 and "packages that could not be installed: broken-one" in said
    assert "do not exist any more: long-gone" in said


def test_a_base_package_that_is_gone_is_named_and_the_rest_goes_on(archive, new):
    new.command("apt-cache", '[ "$2" != p0f ]')
    rc, said = new.install(*BARE, "--backup", archive)
    assert rc == 1 and "packages that could not be installed: p0f" in said
    assert "tshark" in (new.tmp / "installed").read_text().split()
    assert (new.repo / "data" / "dashboard.json").exists()
    # most of the room is taken by now: that is no reason to stop the next try
    rc, said = new.install(*BARE, "--backup", archive, FREE="900")
    assert "not enough room" not in said and "does it work?" in said


def test_a_driver_for_a_newer_kernel_brings_that_kernel(archive, new):
    """The headers of the running kernel may be gone from the archive by then."""
    modules = new.root / "lib" / "modules"
    (modules / "6.18.50+rpt-rpi-2712").rename(modules / "6.18.99+rpt-rpi-2712")
    rc, said = new.install("--yes", "--minimal", "--with", "wifi", "--no-feeds",
                           "--backup", archive)
    assert "dkms install --force -m wifi -v 1.0 -k 6.18.99+rpt-rpi-2712" in new.called
    assert "linux-image-rpi-2712" in (new.tmp / "installed").read_text().split(), said


def test_zeek_comes_also_when_its_version_is_gone(archive, new):
    """The package has the version in its name, and old ones are taken away after a while."""
    _write(new.web / "Release.key", "a key")
    new.command("apt-cache", '[ "$2" != zeek-8.0-core ]')
    rc, said = new.install("--yes", "--minimal", "--with", "zeek", "--no-feeds",
                           "--backup", archive)
    assert "zeek-core" in (new.tmp / "installed").read_text().split(), said
    assert "zeek: did not work" not in said


@pytest.mark.parametrize("dkms", ["0", "1"], ids=["it compiles", "it does not"])
def test_the_driver_takes_over_only_when_it_was_compiled(archive, new, dkms):
    """With the driver of the kernel on the blacklist and no other one, the adapter is dead."""
    new.install("--yes", "--minimal", "--with", "wifi", "--no-feeds", "--backup", archive,
                DKMS=dkms)
    assert "dkms install --force -m wifi -v 1.0 -k 6.18.50+rpt-rpi-2712" in new.called
    assert "linux-headers-rpi-2712" in new.called                 # those of this Pi
    blacklist = new.etc / "modprobe.d" / "sentinel-rtl8188eus-blacklist.conf"
    assert blacklist.exists() == (dkms == "0")


@pytest.mark.parametrize("wrong, says", [
    ({"FREE": "900"}, "not enough room"), ({"OFFLINE": "1"}, "no internet"),
    ({"CLOCK": "3 days"}, "clock of this Pi is wrong"), ("armhf", "Sentinel needs a 64-bit one"),
    ("bookworm", "made for Debian 13"), ("forky", "newer than Debian 13")],
    ids=["disk", "internet", "clock", "32 bit", "old system", "new system"])
def test_what_is_not_right_is_said_before_anything_is_done(archive, new, wrong, says):
    env = wrong if isinstance(wrong, dict) else {}
    if wrong == "armhf":
        new.command("dpkg", "echo armhf")
    if wrong == "bookworm":
        _write(new.etc / "os-release", 'PRETTY_NAME="Debian 12"\nVERSION_ID="12"\n')
    if wrong == "forky":
        _write(new.etc / "os-release", 'PRETTY_NAME="Debian 14"\nVERSION_ID="14"\n')
    rc, said = new.install(*BARE, "--backup", archive, **env)
    assert rc == 1 and "STOPPED:" in said and says in said
    assert "apt-get" not in new.called and not new.repo.exists()


def test_a_dry_run_changes_nothing(archive, new):
    before = sorted(str(p) for p in new.root.rglob("*"))
    new.command("id", "echo 1000")
    rc, said = new.install("--dry-run", "--all", "--backup", archive)
    assert rc == 0 and "nothing was changed" in said, said
    assert sorted(str(p) for p in new.root.rglob("*")) == before
    assert not re.search(r"(?m)^(apt-get|systemctl|git|chown)", new.called)


def test_half_a_download_of_the_script_does_nothing(new):
    """It is piped into bash, which runs what it has so far when the connection breaks."""
    text = INSTALL.read_text(encoding="utf-8")
    cut = _write(new.tmp / "half.sh", text[:text.rindex('main "$@"')])
    p = subprocess.run(["bash", str(cut), *BARE, "--no-backup"], env=new.env, text=True,
                       capture_output=True, timeout=30, check=False)
    assert (p.returncode, p.stdout, p.stderr, new.called) == (0, "", "", "")


def test_a_new_appliance_without_a_backup(old, new):
    old.git("push", "-q", "origin", "HEAD:main")
    old.git("symbolic-ref", "HEAD", "refs/heads/main", cwd=old.tmp / "remote.git")
    rc, said = new.install(*BARE, "--no-backup")
    assert rc == 0 and "a new appliance" in said, said
    assert "the dashboard has no password yet" in said and "restart sentinel-dash" not in new.called
    assert (new.repo / "deploy" / "sentinel.env").read_text() == "SENTINEL_DASH_READONLY=0\n"
    units = {p.name for p in (new.etc / "systemd" / "system").iterdir()}
    assert units == {"sentinel-dashboard.service", "sentinel-tripwire.service",
                     "sentinel-witness.socket", "sentinel-witness@.service",
                     "sentinel-stick.service",
                     "sentinel-ear-kit.socket", "sentinel-ear-kit@.service"}
    assert "enable sentinel-tripwire.service" in new.called         # the others are a decision
    assert "enable sentinel-witness.socket" in new.called \
        and "enable sentinel-witness@" not in new.called
    program = new.root / "usr" / "local" / "libexec" / "sentinel-witness"
    assert program.read_text() == "it counts\n" and program.stat().st_mode & 0o777 == 0o755
    assert program.with_name("sentinel-stick").read_text() == "it loads a driver\n"
    assert (new.etc / "modprobe.d" / "sentinel-stick.conf").read_text() == "blacklist some_driver\n"
    assert (new.etc / "udev" / "rules.d" / "90-sentinel-stick.rules").read_text() == "a rule\n"
    assert "enable sentinel-stick" not in new.called                # a stick starts it
    # The way to set up an extra ear of the radar: it waits, and runs only when somebody knocks.
    assert re.search(r"(?m)^apt-get .*\besptool\b", new.called)
    assert "enable sentinel-ear-kit.socket" in new.called \
        and "enable sentinel-ear-kit@" not in new.called
    program = program.with_name("sentinel-ear-kit")
    assert program.read_text() == "it writes an ear\n"
    assert program.stat().st_mode & 0o777 == 0o755
    port = new.etc / "sysctl.d" / "60-sentinel-lan.conf"
    assert port.read_text() == "port 80\n" and f"sysctl -p {port}" in new.called
    assert "http://127.0.0.1:8000 on the Pi itself" in said and ".local on every" not in said


def test_the_end_says_where_the_dashboard_is_in_the_network(old, new):
    _write(old.repo / "deploy" / "sentinel.env", "SENTINEL_DASH_LAN_PORT=80\n")
    _write(old.etc / "hostname", "OldPi\n")
    old.backup("--small")
    rc, said = new.install(*BARE, "--backup", old.archive())
    assert rc == 0 and "The dashboard: http://oldpi.local on every device in the same" in said, said
    assert "ssh -L" not in said


@pytest.mark.parametrize("there", [True, False], ids=["it had them", "it had none"])
def test_what_a_stick_needs_comes_back_as_it_was(old, new, there):
    """With the code's newest files; and a Pi whose owner had taken them away stays without."""
    if there:
        _write(old.etc / "systemd" / "system" / "sentinel-stick.service",
               (old.repo / "deploy" / "systemd" / "sentinel-stick.service").read_text())
        _write(old.etc / "modprobe.d" / "sentinel-stick.conf", "of an older version\n")
    old.backup("--small")
    rc, said = new.install(*BARE, "--backup", old.archive())
    assert rc == 0, said
    config = new.etc / "modprobe.d" / "sentinel-stick.conf"
    assert (config.read_text() if there else config.exists()) == ("blacklist some_driver\n" if there else False)
    assert (new.etc / "systemd" / "system" / "sentinel-stick.service").exists() == there


def _release(new, archive, size=None):
    """What deploy/publish-backup.sh leaves on GitHub."""
    data, name = archive.read_bytes(), archive.name
    parts = {name: data} if size is None else {
        f"{name}.part{n:02}": data[at:at + size] for n, at in enumerate(range(0, len(data), size))}
    for part, content in parts.items():
        (new.web / part).write_bytes(content)
    _write(new.web / "sentinel-backup.sha256", "".join(
        f"{hashlib.sha256(content).hexdigest()}  {part}\n" for part, content in parts.items()))
    return list(parts)


@pytest.mark.parametrize("size", [None, 9000], ids=["whole", "in parts"])
def test_the_newest_backup_comes_from_github(archive, new, size):
    names = _release(new, archive, size)
    assert (len(names) > 1) == (size is not None)
    rc, said = new.install(*BARE)
    assert rc == 0 and "the checksum is right" in said, said
    assert SECRETS[1] in (new.repo / "data" / "dashboard.json").read_text()


def test_no_answer_is_not_taken_for_no_backup(archive, new):
    """Else a new appliance would be made, and the old data not come back by itself later."""
    _release(new, archive)
    rc, said = new.install(*BARE, GITHUB_DOWN="1")
    assert rc == 1 and "does not say whether there is a backup" in said and not new.repo.exists()
    rc, said = new.install(*BARE)
    assert rc == 0 and SECRETS[1] in (new.repo / "data" / "dashboard.json").read_text(), said


def test_a_download_that_breaks_off_is_kept_for_the_next_try(archive, new):
    (name,) = _release(new, archive)
    rc, said = new.install(*BARE, HALF="1")
    assert rc == 1 and "could not be downloaded" in said and not new.repo.exists()
    assert (new.state / "download" / f"{name}.part").stat().st_size == 1000
    assert new.install(*BARE)[0] == 0


@pytest.mark.parametrize("damage", ["archive", "list"])
def test_a_damaged_download_is_not_used(archive, new, damage):
    (name,) = _release(new, archive)
    if damage == "archive":
        (new.web / name).write_bytes(archive.read_bytes()[:-1] + b"x")
    else:                                             # a name that would lead somewhere else
        _write(new.web / "sentinel-backup.sha256", f"{'0' * 64}  ../../etc/passwd\n")
    rc, said = new.install(*BARE)
    assert rc == 1 and re.search("damaged", said) and not new.repo.exists()


def test_the_menu_works_on_a_terminal(archive, new):
    """Let me choose; switch Zeek off and ESP32 on; go on; and then rather not."""
    pid, fd = pty.fork()
    if pid == 0:                                                    # pragma: no cover
        os.execvpe("bash", ["bash", str(INSTALL), "--backup", str(archive)], new.env)
    said, answers = "", [("[2]:", "3\n"), ("go on:", "1 7 99\n"), ("go on:", "\n"), ("Start?", "n\n")]
    seen = 0
    while True:
        try:
            piece = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not piece:
            break
        said += piece
        if answers and answers[0][0] in said[seen:]:
            seen = len(said)
            os.write(fd, answers.pop(0)[1].encode())
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0 and answers == [], said
    assert "there is no 99" in said and "Nothing was installed." in said
    chosen = re.search(r"(?m)^  (Sentinel itself.*?)\r?$", said).group(1).split(", ")
    assert "esp32" in chosen and "zeek" not in chosen and "kismet" in chosen
    assert not new.repo.exists()


# --------------------------------------------------------------------------- #
# the upload, to a stand-in for GitHub
# --------------------------------------------------------------------------- #
class GitHub(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self, code, thing=None):
        body = json.dumps(thing or {}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        hub = self.server
        hub.asked.append((self.command, self.path.split("?")[0]))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._answer(401, {"message": "Bad credentials"})
        if self.path.startswith("/upload"):
            name = self.path.split("name=")[1]
            if hub.failures:
                hub.failures -= 1
                return self._answer(502, {"message": "try again"})
            hub.files[name] = body
            return self._answer(201, {"size": length})
        if self.command == "PATCH":
            hub.published = json.loads(body)
            return self._answer(200, {"html_url": "https://example.invalid/release"})
        if self.command == "POST":
            hub.release = json.loads(body)
            port = hub.server_address[1]
            return self._answer(201, {"id": 7, "upload_url": f"http://127.0.0.1:{port}/upload{{?name}}"})
        if self.path.endswith("/assets"):
            body = json.dumps([]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        return self._answer(200, {"private": hub.private})

    do_GET = do_POST = do_PATCH = do_DELETE = _handle


@pytest.fixture
def hub():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    server.asked, server.files, server.failures, server.private = [], {}, 0, True
    server.release = server.published = None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def _publish(old, hub, archive, *args, token=TOKEN, part_mb="1900"):
    # a curl that writes down how it was called, as a list of processes would show it
    old.command("curl", 'exec /usr/bin/curl "$@"')
    p = subprocess.run(
        ["bash", str(PUBLISH), *args, str(archive)], capture_output=True, text=True, timeout=60,
        check=False, stdin=subprocess.DEVNULL, start_new_session=True,
        env={**old.env, "GITHUB_TOKEN": token, "SENTINEL_BACKUP_PAUSE": "0",
             "SENTINEL_BACKUP_API": f"http://127.0.0.1:{hub.server_address[1]}",
             "SENTINEL_BACKUP_PART_MB": part_mb})
    said = p.stdout + p.stderr
    assert token not in said + old.log.read_text(encoding="utf-8")
    assert list((old.tmp / "tmp").iterdir()) == []
    return p.returncode, said


def test_what_is_uploaded_can_be_installed(old, archive, new, hub):
    hub.failures = 1                                                    # it tries again
    rc, said = _publish(old, hub, archive, "--yes")
    assert rc == 0 and "https://example.invalid/release" in said, said
    assert hub.release["draft"] is True and hub.published["draft"] is False
    assert hub.files[archive.name] == archive.read_bytes()
    for name, content in hub.files.items():
        (new.web / name).write_bytes(content)
    rc, said = new.install(*BARE)
    assert rc == 0 and "the checksum is right" in said, said


def test_a_large_archive_goes_up_in_parts(old, hub, tmp_path):
    raw = _write(tmp_path / "raw", "").with_name("raw")
    raw.write_bytes(os.urandom(2_500_000))
    big = tmp_path / "sentinel-backup-x-20260101-0000-small.tar.zst"
    subprocess.run(["zstd", "-q", str(raw), "-o", str(big)], check=True)
    rc, said = _publish(old, hub, big, "--yes", part_mb="1")
    assert rc == 0, said
    parts = sorted(n for n in hub.files if ".part" in n)
    assert [n[-2:] for n in parts] == ["00", "01", "02"]
    assert b"".join(hub.files[n] for n in parts) == big.read_bytes()
    listed = [line.split("  ")[1] for line in hub.files["sentinel-backup.sha256"].decode().splitlines()]
    assert listed == parts
    assert [p.name for p in tmp_path.iterdir() if "publish" in p.name] == []


def test_a_public_upload_has_to_be_meant(old, archive, hub):
    """The archive holds the key that signs the dashboard's logins: "--yes" is not enough."""
    hub.private = False
    rc, said = _publish(old, hub, archive, "--yes")
    assert rc == 1 and "THIS REPOSITORY IS PUBLIC" in said and hub.release is None
    rc, said = _publish(old, hub, archive, "--yes", "--public")
    assert rc == 0 and archive.name in hub.files, said


@pytest.mark.parametrize("answer, there", [("y", False), ("public", True)])
def test_a_public_upload_takes_more_than_a_y(old, archive, hub, answer, there):
    hub.private = False
    env = {**old.env, "GITHUB_TOKEN": TOKEN,
           "SENTINEL_BACKUP_API": f"http://127.0.0.1:{hub.server_address[1]}"}
    pid, fd = pty.fork()
    if pid == 0:                                                    # pragma: no cover
        os.execvpe("bash", ["bash", str(PUBLISH), str(archive)], env)
    said, asked = "", False
    while True:
        try:
            piece = os.read(fd, 4096).decode(errors="replace")
        except OSError:
            break
        if not piece:
            break
        said += piece
        if "type the word public:" in said and not asked:
            asked = True
            os.write(fd, f"{answer}\n".encode())
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0 and asked, said
    assert (archive.name in hub.files) == there and TOKEN not in said


def test_only_a_small_backup_is_uploaded(old, hub):
    """The full one was not searched for tokens."""
    old.backup()
    rc, said = _publish(old, hub, old.archive(), "--yes")
    assert rc == 1 and "not the name of a small backup" in said and hub.asked == []


def test_an_upload_that_fails_leaves_no_release(old, archive, hub):
    hub.failures = 99
    rc, said = _publish(old, hub, archive, "--yes")
    assert rc == 1 and hub.published is None
    assert hub.asked[-1] == ("DELETE", "/repos/abdullah-samir/sentinel/releases/7")
    rc, said = _publish(old, hub, archive, "--yes", token="ghp_wrong")
    assert rc == 1 and "does not know this token" in said


def test_the_upload_asks_first_and_takes_no_token_as_an_argument(old, archive, hub):
    rc, said = _publish(old, hub, archive)                          # nobody is there to answer
    assert rc == 1 and "--yes" in said and hub.release is None
    p = subprocess.run(["bash", str(PUBLISH), str(archive), TOKEN], capture_output=True, text=True,
                       timeout=30, check=False, env=old.env)
    assert p.returncode == 1 and "does not belong on the command line" in p.stderr
    assert TOKEN not in p.stdout + p.stderr


# --------------------------------------------------------------------------- #
# the guide
# --------------------------------------------------------------------------- #
def test_the_guide_and_the_script_know_the_same_parts_and_options():
    script, guide = INSTALL.read_text(encoding="utf-8"), GUIDE.read_text(encoding="utf-8")
    parts = dict(re.findall(r'(?m)^  "([a-z0-9-]+)\|(?:yes|no)\|(\d+)\|', script))
    table = dict(re.findall(r"(?m)^\| `([a-z0-9-]+)` \|.*?\| (\d+) MB \|", guide))
    assert parts == table and len(parts) > 8
    usage = script.split("usage() {", 1)[1].split("\n}", 1)[0]
    options = set(re.findall(r"--[a-z-]+", usage))
    for line in re.findall(r"(?m)^.*(?:install\.sh|bash -s).*(?:\\\n.*)*$", guide):
        for option in re.findall(r"(?<= )--(?!wildcards|zstd)[a-z-]+", line):
            assert option in options, option
    for name in parts:                                      # each has the function that does it
        assert f"part_{name.replace('-', '_')}() {{" in script
