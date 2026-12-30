# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Root's helper of the 5 GHz ear (deploy/sentinel-measure): what it accepts, what it changes, and
above all that everything is as before afterwards, however it ends."""
from __future__ import annotations

import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from tests.radio import simmeasure as sim
from tests.radio.simmeasure import LAMP, OURS, PHONE, ROUTER, USUAL, Pi, packet

ROOT = Path(__file__).resolve().parents[2]
REPO_UNIT = ROOT / "deploy/systemd/sentinel-measure@.service"


@pytest.fixture
def m():
    module = sim.load()
    module.signal = types.SimpleNamespace(signal=lambda *a: None, SIGTERM=15, SIG_IGN=1)
    module.ADAPTER_BACK, module.SILENT_S = .05, 5.0
    return module


@pytest.fixture
def pi(m, tmp_path):
    return Pi(m, tmp_path).build()


class Radar:
    """The other side of the socket, and the helper in a thread."""

    def __init__(self, pi, asks={"channel": 36}):
        self.pi, self.got, self.over = pi, b"", False
        self.line, theirs = socket.socketpair()
        self.line.settimeout(5)
        self.thread = threading.Thread(target=self._serve, args=(theirs,), daemon=True)
        self.thread.start()
        if asks is not None:
            self.line.sendall(asks if isinstance(asks, bytes) else json.dumps(asks).encode() + b"\n")

    def _serve(self, theirs):
        with theirs:
            self.pi.m.serve(theirs)

    def next(self):
        """The next message: the words of a line, or the parts of a measurement."""
        while True:
            if len(self.got) >= 3:
                kind, length = struct.unpack_from("<cH", self.got)
                if len(self.got) >= 3 + length:
                    body, self.got = self.got[3:3 + length], self.got[3 + length:]
                    return json.loads(body) if kind == b"J" else (
                        *struct.unpack_from("<dbBB6s", body), body[17:])
            data = self.line.recv(1 << 16)
            if not data:
                return None
            self.got += data

    def until(self, wanted):
        while (said := self.next()) is not None:
            if isinstance(said, dict) and wanted in said:
                return said
        raise AssertionError(f"it never said {wanted!r}")

    def measured(self, many=1):
        out = []
        while len(out) < many:
            said = self.next()
            assert said is not None
            if isinstance(said, tuple):
                out.append(said)
        return out

    def hang_up(self):
        self.line.close()
        self.thread.join(10)
        assert not self.thread.is_alive()


# --- the ordinary way ---------------------------------------------------------------------------
def test_it_measures_and_puts_all_back(pi):
    radar = Radar(pi)
    ready = radar.until("ready")
    assert (ready["channel"], ready["width"]) == (36, 80)
    assert pi.chip()["firmware"] == OURS and pi.chip()["channel"] == 0xe02a
    pi.air.chip.send(packet(ROUTER, dbm=-47))
    before = time.monotonic()
    at, dbm, how, first, sender, numbers = radar.measured()[0]
    assert (dbm, how, first, sender, len(numbers)) == (-47, 1, 0x80, ROUTER, 1024)
    assert before - 1 < at <= time.monotonic()
    radar.hang_up()
    assert pi.as_before()
    assert pi.did() == ["nmcli general reload conf", "nmcli device set wlan2 managed no",
                        "rmmod brcmfmac_cyw brcmfmac", "modprobe brcmfmac", "measures",
                        "nmcli general reload conf",
                        "rmmod brcmfmac_cyw brcmfmac", "modprobe brcmfmac"]


def test_the_kernel_looks_for_firmware_elsewhere_only_while_the_driver_is_loaded(pi):
    radar = Radar(pi)
    radar.until("ready")
    assert (pi.root / pi.m.SEARCH).read_text().rstrip("\0") == ""
    assert (pi.root / pi.m.RUN / "firmware/brcm").is_dir()
    radar.hang_up()


def test_a_folder_that_somebody_else_has_told_the_kernel_comes_back(pi):
    (pi.root / pi.m.SEARCH).write_text("/opt/firmware\n")
    radar = Radar(pi)
    radar.until("ready")
    radar.hang_up()
    assert (pi.root / pi.m.SEARCH).read_text() == "/opt/firmware"
    assert pi.chip()["firmware"] == USUAL


def test_an_adapter_with_a_new_name_is_found_by_its_driver(pi):
    (pi.root / "renames").touch()
    radar = Radar(pi)
    radar.until("ready")
    pi.air.chip.send(packet())
    radar.measured()
    radar.hang_up()
    assert pi.m.adapters() == ["wlan3"] and pi.chip()["firmware"] == USUAL
    assert pi.note()["state"] == 30


def test_an_adapter_that_its_owner_keeps_from_networkmanager_stays_so(pi):
    pi.note(state=10)
    radar = Radar(pi)
    radar.until("ready")
    (pi.root / pi.m.RUN / "state.json").read_text().index('"managed": false')
    pi.nmcli = lambda argv, said, real=pi.nmcli: (pi.did(said), "")[1] \
        if argv[-1] == "yes" else real(argv, said)
    radar.hang_up()
    assert not any(d.endswith("managed yes") for d in pi.did())


# --- when it says no --------------------------------------------------------------------------
@pytest.mark.parametrize("asks", [
    b"\n", b"{}\n", b"[36]\n", b"x" * 200, {"channel": 6}, {"channel": 38}, {"channel": "36"},
    {"channel": True}, {"channel": 36.0}, {"channel": 10 ** 30}, {"channel": None},
    b"[" * 150 + b"\n", {"channel": -36}, {"channel": 173}])
def test_a_question_that_makes_no_sense_changes_nothing(pi, asks):
    radar = Radar(pi, asks)
    assert radar.next() == {"no": "The question was not understood."}
    assert radar.next() is None
    assert pi.did() == [] and pi.as_before()


def _route(pi):
    (pi.root / "proc/net/route").write_text("Iface\tDestination\nwlan2\t00000000\t010200C0\n")


def _set(pi, what, said):
    (pi.root / "sys/class/net/wlan2" / what).write_text(said + "\n")


@pytest.mark.parametrize("happens, why", [
    (_route, "The built-in Wi-Fi is the box's way to the internet."),
    (lambda pi: _set(pi, "carrier", "1"), "The built-in Wi-Fi carries a connection."),
    (lambda pi: _set(pi, "operstate", "up"), "The built-in Wi-Fi carries a connection."),
    (lambda pi: pi.addressed.append("wlan2"), "The built-in Wi-Fi carries a connection."),
    (lambda pi: _set(pi, "master", ""), "The built-in Wi-Fi carries a connection."),
    (lambda pi: pi.note(state=50), "The built-in Wi-Fi carries a connection."),
    (lambda pi: pi.kinds.update(wlan2=3), "The built-in Wi-Fi is a hotspot now."),
    (lambda pi: pi.kinds.update(wlan2=6), "The built-in Wi-Fi is lent to something else now."),
    (lambda pi: _set(pi, "type", "803"), "The built-in Wi-Fi is lent to something else now."),
    (lambda pi: (pi.root / "proc/net/packet").write_text(
        f"sk\n0 3 3 0003 {pi.m.number('wlan2')} 1 0 0 7\n"),
     "The built-in Wi-Fi is lent to something else now."),
    (lambda pi: pi.plug("wlan5", "brcmfmac"), "Two adapters use the driver of the built-in Wi-Fi."),
    (lambda pi: pi.chip(number=43430), "The Wi-Fi chip of this model cannot measure."),
    (lambda pi: sim.shutil.rmtree(pi.root / "sys/class/net/wlan2"),
     "The built-in Wi-Fi is not there."),
    (lambda pi: (pi.root / pi.m.FIRMWARE).unlink(), "The measuring firmware is not installed."),
    (lambda pi: (pi.root / pi.m.FIRMWARE).chmod(0o666),
     "The measuring firmware is not safe: others than root can change it."),
    (lambda pi: (pi.root / pi.m.FIRMWARE).parent.chmod(0o777),
     "The measuring firmware is not safe: others than root can change it.")])
def test_a_chip_that_is_used_is_left_alone(pi, happens, why):
    happens(pi)
    radar = Radar(pi)
    assert radar.until("no")["no"] == why
    assert radar.next() is None
    assert pi.did() == [] and not (pi.root / pi.m.RUN / "state.json").exists()


def test_only_one_measures(pi):
    first = Radar(pi)
    first.until("ready")
    second = Radar(pi)
    assert "already" in second.until("no")["no"]
    second.hang_up()
    assert pi.chip()["firmware"] == OURS                       # the first one goes on
    pi.m.sys = types.SimpleNamespace(argv=["x", "put-back"], stderr=sys.stderr)
    assert pi.m.main() == 0                                    # what systemd calls after the second
    assert pi.chip()["firmware"] == OURS
    first.hang_up()
    assert pi.as_before()


# --- when something goes wrong ------------------------------------------------------------------
def test_when_nothing_comes_it_is_loaded_again_and_then_gives_up(pi):
    pi.m.SILENT_S = .05
    radar = Radar(pi)
    said = [radar.until("again")["again"] for _ in range(3)]
    assert said == [1, 2, 3]
    assert radar.until("no")["no"] == "Nothing was heard on channel 36."
    radar.hang_up()
    assert pi.as_before() and pi.did().count("measures") == 4


def test_what_lasted_may_fall_as_often_again(pi):
    pi.m.SILENT_S, pi.m.LASTED_S = .05, 0.0
    radar = Radar(pi)
    assert [radar.until("again")["again"] for _ in range(6)] == [1] * 6
    radar.hang_up()
    assert pi.as_before()


def test_a_chip_that_falls_is_loaded_again(pi):
    radar = Radar(pi)
    radar.until("ready")
    pi.air.dead = True
    pi.air.chip.send(packet())
    again = radar.until("again")
    assert again == {"again": 1, "why": "The built-in Wi-Fi went away while it measured."}
    radar.until("ready")
    pi.air.chip.send(packet(PHONE))
    assert radar.measured()[0][4] == PHONE
    radar.hang_up()
    assert pi.as_before()


@pytest.mark.parametrize("trouble, why", [
    ("modprobe", "The built-in Wi-Fi did not come back after its driver was loaded."),
    ("firmware", "The built-in Wi-Fi did not take the measuring firmware."),
    ("rmmod", "The built-in Wi-Fi did not take the measuring firmware.")])
def test_a_load_that_fails_is_tried_again(pi, trouble, why):
    pi.trouble[trouble] = 1
    radar = Radar(pi)
    assert radar.until("again")["why"] == why
    radar.until("ready")
    radar.hang_up()
    assert pi.as_before()


def test_a_chip_that_never_loads_is_given_up_and_put_back(pi):
    pi.trouble["firmware"] = 100
    radar = Radar(pi)
    assert "did not take" in radar.until("no")["no"]
    radar.hang_up()
    assert pi.as_before()


def test_who_hangs_up_while_the_chip_fails_does_not_wait_for_all_the_tries(pi):
    pi.trouble["firmware"] = 100
    radar = Radar(pi)
    radar.line.shutdown(socket.SHUT_WR)
    radar.until("again")
    radar.thread.join(10)
    assert pi.did().count("modprobe brcmfmac") <= 2 and pi.as_before()


def test_a_chip_that_needs_a_second_try_to_come_back_gets_it(pi):
    radar = Radar(pi)
    radar.until("ready")
    pi.trouble["modprobe"] = 1
    radar.hang_up()
    assert pi.as_before()


def test_what_does_not_come_back_is_tried_again_the_next_time(pi):
    radar = Radar(pi)
    radar.until("ready")
    pi.trouble["rmmod"] = 2
    radar.hang_up()
    assert pi.chip()["firmware"] == OURS and (pi.root / pi.m.RUN / "state.json").exists()
    radar = Radar(pi)
    radar.until("ready")                                       # tidied up first
    assert pi.did().count("rmmod brcmfmac_cyw brcmfmac") == 5
    radar.hang_up()
    assert pi.as_before()


@pytest.mark.parametrize("refuse, width, spec", [
    ([0xe02a], 40, 0xd826), ([0xe02a, 0xd826], 20, 0xd024)])
def test_a_channel_that_is_not_allowed_so_wide_is_measured_narrower(pi, refuse, width, spec):
    pi.refuse = refuse
    radar = Radar(pi)
    assert radar.until("ready")["width"] == width
    many = 64 * width // 20
    pi.air.chip.send(packet(spec=spec, many=many, how=1))
    assert len(radar.measured()[0][5]) == 4 * many
    assert pi.chip()["channel"] == spec
    radar.hang_up()


def test_a_channel_that_is_not_allowed_at_all(pi):
    pi.refuse = [0xe02a, 0xd826, 0xd024]
    radar = Radar(pi)
    assert radar.until("no")["no"] == "The built-in Wi-Fi cannot listen on channel 36 here."
    radar.hang_up()
    assert pi.as_before()


def test_a_radar_that_does_not_read_loses_waves_and_never_holds_the_helper_up(pi):
    pi.m.WAITING, pi.m.APART_S = 60_000, 0.0
    radar = Radar(pi)
    radar.until("ready")
    for turn in range(40):
        for n in range(20):
            try:
                pi.air.chip.send(packet(bytes([2, 0, 0, 0, 9, n])))
            except BlockingIOError:
                pass
        time.sleep(.01)
    got = []
    radar.line.settimeout(.5)
    try:
        while True:
            got.append(radar.next())
    except TimeoutError:
        pass
    assert all(len(x[5]) == 1024 for x in got if isinstance(x, tuple))     # whole ones only
    radar.hang_up()
    assert pi.as_before()


def test_a_radar_that_hangs_for_seconds_does_not_cost_a_new_start_of_the_chip(pi):
    """The pipe to the radar is full: a pause of the dashboard is no fault of the chip."""
    pi.m.WAITING, pi.m.APART_S, pi.m.ASKS_S = 60_000, 0.0, .3
    radar = Radar(pi)
    radar.until("ready")
    end = time.monotonic() + 1.5
    while time.monotonic() < end:
        for n in range(20):
            try:
                pi.air.chip.send(packet(bytes([2, 0, 0, 0, 9, n])))
            except BlockingIOError:
                pass
        time.sleep(.002)
    radar.line.settimeout(.9)
    got = []
    with pytest.raises(TimeoutError):                          # the last word is a second old
        while True:
            got.append(radar.next())
    assert not any("again" in x for x in got if isinstance(x, dict))
    radar.hang_up()
    assert pi.did().count("measures") == 1 and pi.as_before()


def test_a_question_that_comes_letter_by_letter_does_not_keep_the_chip_for_minutes(pi):
    pi.m.ASKS_S = .3
    radar = Radar(pi, None)
    begun = time.monotonic()
    with pytest.raises(OSError):
        while time.monotonic() - begun < 5:
            radar.line.sendall(b" ")
            time.sleep(.05)
    assert time.monotonic() - begun < 2
    radar.hang_up()
    assert pi.did() == []


@pytest.mark.parametrize("jump", [-3600, 3600])
def test_a_clock_that_is_set_meanwhile_makes_no_waves_of_the_past(m, monkeypatch, jump):
    measuring = m.Measuring(types.SimpleNamespace(send=lambda data, _flags: len(data)))
    measuring.width, measuring.spec = 80, 0xe02a
    stamp = struct.pack("=qq", int(time.time()) - jump, 0)
    given = [(packet(), [(1, 35, stamp)], 0, None)]

    def recvmsg(*_args):
        if not given:
            raise BlockingIOError
        return given.pop()
    before = time.monotonic()
    assert measuring.fetch(types.SimpleNamespace(recvmsg=recvmsg)) == 1
    assert before <= measuring.sent[ROUTER] <= time.monotonic()


# --- what the chip says is not believed ----------------------------------------------------------
def test_only_a_measurement_of_the_chip_is_one(m):
    good = packet()
    assert m.measurement(good, 0xe02a, 256)[:4] == (-50, 1, 0x80, ROUTER)
    assert m.measurement(good + b"\0\0\0\0", 0xe02a, 256)[4] == good[46:]     # seen in a recording
    bad = [b"", good[:45], good[:-1], b"\x46" + good[1:], good[:9] + b"\6" + good[10:],
           good[:12] + b"\x0a\0\0\1" + good[16:], good[:22] + b"\0\x35" + good[24:],
           good[:28] + b"\x11\x12" + good[30:], packet(spec=0xe32a)]
    assert [m.measurement(x, 0xe02a, 256) for x in bad] == [None] * len(bad)
    group = packet(b"\x03\0\0\0\0\1")                          # a sender that asks for its width
    assert m.measurement(group, 0xe02a, 256)[3] == ROUTER


def test_the_channels_as_the_chip_writes_them(m):
    # The first from a recording of this chip, the others by the same rule from nexmon's bcmwifi.
    assert [m.spec(*x) for x in ((36, 80), (48, 80), (36, 40), (40, 40), (36, 20), (149, 80),
                                 (165, 80), (165, 40), (165, 20), (140, 80), (64, 80))] == [
        0xe02a, 0xe32a, 0xd826, 0xd926, 0xd024, 0xe09b, None, None, 0xd0a5, 0xe28a, 0xe33a]
    assert all(m.spec(c, 20) for c in m.CHANNELS)


def test_two_frames_at_once_of_one_sender_count_as_one(pi):
    radar = Radar(pi)
    radar.until("ready")
    for sender in (PHONE, PHONE, LAMP, PHONE):
        pi.air.chip.send(packet(sender))
    assert [x[4] for x in radar.measured(2)] == [PHONE, LAMP]
    assert radar.until("seen")["seen"] in (4, 3, 1)
    radar.hang_up()


def test_a_flood_of_invented_senders_stays_small(m):
    measuring = m.Measuring(types.SimpleNamespace(send=lambda data, _flags: len(data)))
    air = sim.Air()
    measuring.width, measuring.spec = 80, 0xe02a
    for n in range(300):
        try:
            air.chip.send(packet(struct.pack(">HI", 0x0200, n)))
        except BlockingIOError:
            measuring.fetch(air)
            air.chip.send(packet(struct.pack(">HI", 0x0200, n)))
    measuring.fetch(air)
    assert len(measuring.sent) == m.SENDERS


# --- killed ----------------------------------------------------------------------------------
KILLED = """
import os, sys
from pathlib import Path
from tests.radio import simmeasure as sim
m = sim.load()
m.ADAPTER_BACK = .05
pi = sim.Pi(m, Path(sys.argv[1]))
if sys.argv[2] == "put-back":
    sys.argv[1:] = ["put-back"]
else:
    os.dup2(int(sys.argv[2]), 3)
sys.exit(m.main())
"""


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL])
def test_killed_in_the_middle_everything_comes_back(pi, how):
    line, theirs = socket.socketpair()
    child = subprocess.Popen([sys.executable, "-c", KILLED, str(pi.root), str(theirs.fileno())],
                             cwd=ROOT, pass_fds=(theirs.fileno(),))
    line.settimeout(20)
    line.sendall(b'{"channel": 36}\n')
    assert b'"ready"' in line.recv(4096)
    child.send_signal(how)
    child.wait(20)
    if how == signal.SIGKILL:
        assert pi.chip()["firmware"] == OURS                   # the chip still measures
    # systemd calls it after every end.
    after = subprocess.run([sys.executable, "-c", KILLED, str(pi.root), "put-back"], cwd=ROOT,
                           timeout=20)
    assert after.returncode == 0 and pi.as_before()


EVERYWHERE = """
import os, signal, socket, sys, threading, time
from pathlib import Path
from tests.radio import simmeasure as sim
root, how = Path(sys.argv[1]), int(sys.argv[2])

def helper(pi, line, stop):
    '''Ends itself at the dealing with the system number `stop`: before it, or just after it.'''
    m, count = pi.m, [0]
    def step():
        count[0] += 1
        if count[0] == stop:
            os.kill(os.getpid(), how)
    def wrapped(what):
        def do(*a, **k):
            step()
            out = what(*a, **k)
            step()
            return out
        return do
    for name in ("run", "search_in", "own_folder", "go_up", "packets"):
        setattr(m, name, wrapped(getattr(m, name)))
    m.Radio._ask = staticmethod(wrapped(m.Radio._ask))
    m.Notes.write = wrapped(m.Notes.write)
    os.dup2(line.fileno(), 3)
    sys.argv[1:] = []
    m.main()
    (pi.root / "steps").write_text(str(count[0]))

def radar(line):
    line.sendall(b'{"channel": 36}\\n')
    got = b""
    while b'"ready"' not in got:
        more = line.recv(4096)
        if not more:
            break
        got += more
    line.shutdown(socket.SHUT_WR)
    try:
        while line.recv(4096):
            pass
    except OSError:
        pass

stop, bad, ended = 0, [], False
while not ended:
    stop += 1
    m = sim.load()
    m.ADAPTER_BACK = .01
    pi = sim.Pi(m, root / str(stop))
    pi.root.mkdir()
    pi.build()
    mine, theirs = socket.socketpair()
    child = os.fork()
    if child == 0:
        mine.close()
        try:
            helper(pi, theirs, stop)
        finally:
            os._exit(0)
    theirs.close()
    radar(mine)
    os.waitpid(child, 0)
    ended = (pi.root / "steps").exists()
    if os.fork() == 0:                                         # what systemd calls then
        sys.argv[1:] = ["put-back"]
        os._exit(m.main())
    if os.wait()[1] or not pi.as_before():
        bad.append(stop)
print(stop, bad)
"""


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL])
def test_killed_at_any_step_everything_comes_back(tmp_path, how):
    said = subprocess.run([sys.executable, "-c", EVERYWHERE, str(tmp_path), str(int(how))],
                          cwd=ROOT, capture_output=True, text=True, timeout=120)
    steps, bad = said.stdout.split(" ", 1)
    assert int(steps) > 40 and bad.strip() == "[]", said.stderr[-2000:]


def test_told_to_end_it_leaves_no_command_behind(m, tmp_path):
    """An rmmod that goes on by itself would take the driver away after the way back is over."""
    class Told(BaseException):
        pass

    def told(*_a):
        raise Told
    before = signal.signal(signal.SIGALRM, told)
    try:
        signal.setitimer(signal.ITIMER_REAL, .3)
        with pytest.raises(Told):
            m.run("sh", "-c", f"echo $$ > {tmp_path}/pid; exec sleep 30")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / "pid").read_text()), 0)


def test_a_terminal_that_has_gone_does_not_stop_the_way_back(m, monkeypatch):
    def gone(*_a, **_k):
        raise OSError(5, "Input/output error")
    monkeypatch.setattr(m, "print", gone, raising=False)
    m.note("the built-in Wi-Fi is as it was")


# --- the way to the kernel ------------------------------------------------------------------------
def test_the_question_to_netlink_is_the_one_that_the_driver_reads(m):
    """Byte by byte what `struct brcmf_vndr_dcmd_hdr` and nl80211 want."""
    asked = []
    m.Radio._ask = staticmethod(lambda family, command, body, version=0:
                                asked.append((family, command, body)) or
                                [{1: struct.pack("=H", 28), m.A_DATA:
                                  m.attribute(2, b"\x2a\xe0" + bytes(10)) + m.attribute(1, b"\x0c\0")}])
    radio = m.Radio("nothing")
    radio.index = 5
    assert radio.channel() == 0xe02a
    order = struct.pack("<IiIII", 262, 12, 20, 0, 0) + b"chanspec\0\0\0\0"
    assert asked[1] == (28, 103, b"\x08\0\x03\0\x05\0\0\0" + b"\x08\0\xc3\0\x18\x10\0\0"
                        + b"\x08\0\xc4\0\x01\0\0\0" + b"\x24\0\xc5\0" + order)


def test_the_kernel_of_this_computer_understands_it(m):
    """Only reads, and only what everybody may read. A command to a chip is for root alone."""
    if not os.path.exists("/sys/class/ieee80211"):
        pytest.skip("no Wi-Fi in this kernel")
    try:
        family = m.Radio._ask(m.CONTROL, 3, m.attribute(2, b"nl80211\0"), 1)[0][1]
    except OSError:
        pytest.skip("no nl80211 here")
    assert struct.unpack("=H", family[:2])[0] >= 16
    if os.getuid():
        with pytest.raises(OSError):
            m.Radio("lo").firmware(m.GET_NAMED, b"ver\0")


# --- the unit --------------------------------------------------------------------------------------
def test_the_unit_runs_roots_own_copy_and_tidies_up():
    said = REPO_UNIT.read_text()
    assert "ExecStart=/usr/local/libexec/sentinel-measure\n" in said
    assert "ExecStopPost=/usr/local/libexec/sentinel-measure put-back\n" in said
    assert "KillMode=mixed" in said and "RuntimeDirectoryPreserve=yes" in said
    assert re.search(r"^RuntimeDirectory=(.*)$", said, re.M)[1] == "sentinel-measure"
    assert sim.load().RUN == "run/sentinel-measure"
    socket_ = REPO_UNIT.with_name("sentinel-measure.socket").read_text()
    assert "SocketMode=0660" in socket_ and "Accept=yes" in socket_


def test_it_uses_nothing_that_a_user_can_change():
    said = sim.SCRIPT.read_text()
    assert said.startswith("#!/usr/bin/python3 -I\n") and "/home/" not in said
    assert "shell=True" not in said and "from core" not in said
    assert "wlan0" not in said and "radio wifi off" not in said
