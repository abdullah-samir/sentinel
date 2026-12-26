#!/usr/bin/env python3
# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The way back: the board runs your own program again, as before the radio addition.

    ~/sentinel-board/back                 switches back to your own program. Asks nothing.
    ~/sentinel-board/back --everything    writes the whole copy of the board back. Asks for "yes".

guard-kit.py puts this file, under the name "back", into ~/sentinel-board beside the copy of the
board and beside esptool. It needs nothing but Python itself: no project, no PlatformIO, no network,
no dashboard, no venv. It must work on the day when everything else is broken.

The kit uses the same pieces (the line, the chip, the port), so they are tried out in every
installation before the way back is ever needed.
"""
from __future__ import annotations

import fcntl
import glob
import hashlib
import json
import os
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import traceback
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Deque, Dict, List, NamedTuple, Optional, Sequence, Tuple

BLOCK = 4096                               # what the memory of the chip erases in one go
SPEEDS = (460800, 230400, 115200)          # each try is slower than the one before
PAUSE = 0.05                               # seconds between two looks at the line
KEEP = ("--flash-mode", "keep", "--flash-freq", "keep", "--flash-size", "keep")
KIT = "deploy/esp-guard/guard-kit.py"
BACK = "~/sentinel-board/back"

NO_ANSWER = ("The board does not answer. Hold its button BOOT, press RESET, let go of both, "
             "and start this again.")
NO_BOARD = "Your board is not there. Is its cable plugged in? Then start this again."
OTHER_BOARD = "This is another board than the one the kit has worked on. Nothing was changed."
USUAL_WAY = ("To get your own program without this, write your project to the board in your usual "
             "way.")
CABLE = ("Pull the cable of the board, plug it in again, wait a minute, "
         f"and start this once more: {BACK}")


# The clock of everything that listens to the board. The tests turn it by hand.
def now() -> float:
    return time.monotonic()


def rest(seconds: float) -> None:
    time.sleep(seconds)


class Stop(Exception):
    """Why nothing goes on, as a sentence for the owner."""


class Untouched(Stop):
    """The same, found while the board waits in its loader and before anything was written: the
    board has to be started again as it was."""


class Damaged(Untouched):
    """A file that the way back needs is not what it was."""


# --------------------------------------------------------------------------- #
# the private folder
# --------------------------------------------------------------------------- #
class Folder:
    """~/sentinel-board: the copy of the board and all that the way back needs. Only the owner can
    read it. What is noted here is on the card before the next step begins."""

    def __init__(self, path) -> None:
        self.path = Path(path)

    def __truediv__(self, name: str) -> Path:
        return self.path / name

    def read(self, name: str) -> dict:
        try:
            data = json.loads((self.path / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def write(self, name: str, data) -> Path:
        """Replace a file in one go: a dict as JSON, or bytes as they are."""
        if not isinstance(data, (bytes, bytearray)):
            data = json.dumps(data, indent=1).encode("utf-8")
        path = self.path / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, new = tempfile.mkstemp(dir=path.parent, prefix=".new-")      # mode 0600
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        settle(new)
        os.replace(new, path)
        sync(path.parent)
        return path

    def log(self, text: str) -> None:
        """For the owner's eyes only: may hold names of files and words of the board."""
        try:
            fd = os.open(self.path / "log.txt", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", errors="replace") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text.rstrip()}\n")
        except OSError:
            pass                           # a full card must not stop the way back

    def lock(self) -> Optional[int]:
        """The one place for whoever works on the board, or None when it is taken. The kernel
        gives it free however the holder ends."""
        fd = os.open(self.path / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return None
        return fd


def sync(path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def settle(path) -> None:
    """On the card, and for the owner alone."""
    os.chmod(path, 0o600)
    sync(path)


def checksum(path) -> str:
    total = hashlib.sha256()
    with open(path, "rb") as f:
        for piece in iter(lambda: f.read(1 << 20), b""):
            total.update(piece)
    return total.hexdigest()


# --------------------------------------------------------------------------- #
# other programs
# --------------------------------------------------------------------------- #
def run(args: Sequence, seconds: float, stopping: Callable[[], bool] = lambda: False,
        **more) -> Tuple[int, str]:
    """Run a program to its end: (exit code, all it said). -1 when it took too long. ``stopping``
    ends it early, with everything it has started."""
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen([str(a) for a in args], stdin=subprocess.DEVNULL, stdout=out,
                             stderr=subprocess.STDOUT, start_new_session=True, **more)
        end, code = time.monotonic() + seconds, None
        try:
            while code is None:
                try:
                    code = p.wait(0.2)
                except subprocess.TimeoutExpired:
                    if stopping():
                        raise Stop("You asked me to stop.") from None
                    if time.monotonic() > end:
                        code = -1
        finally:
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
        out.seek(0)
        return code, out.read().decode("utf-8", "replace")


class Seen(NamedTuple):
    address: str
    size: int                              # of its memory, in bytes


class Chip:
    """The memory of the board, through Espressif's esptool. It never erases by itself, forces
    nothing, and writes only where it is told to."""

    def __init__(self, esptool, port: str, folder: Folder,
                 stopping: Callable[[], bool] = lambda: False) -> None:
        self.esptool, self.port, self.folder, self.stopping = esptool, port, folder, stopping
        self.speeds = list(SPEEDS)

    def call(self, *command, after: str = "no-reset", size: int = 0,
             may_stop: bool = True) -> Tuple[bool, str]:
        """(True, text) when it worked, (False, text) when the chip holds something else than the
        file. Three tries; Stop when none of them worked."""
        name = command[0]
        while self.speeds:
            speed = self.speeds[0]
            code, text = run(
                [self.esptool, "--chip", "esp32s3", "--port", self.port, "--baud", speed,
                 "--before", "default-reset", "--after", after, *command],
                seconds=90 + size * 10 / speed * 3,
                stopping=self.stopping if may_stop else lambda: False, cwd=self.folder.path)
            self.folder.log(f"esptool {name} at {speed}: exit {code}\n{text}")
            if code == 0:
                return True, text
            if "Verification failed" in text:
                return False, text
            if re.search(r"This chip is .*, not ", text):
                raise Stop("The board on this port is not an ESP32-S3. Nothing was changed.")
            if not os.path.exists(self.port):
                raise Stop(NO_BOARD)
            if "the port is busy" in text:
                raise Stop("Another program uses the port of the board. End it, then start this "
                           "again.")
            if len(self.speeds) == 1:
                break
            del self.speeds[0]
        self.speeds = list(SPEEDS)
        raise Stop(NO_ANSWER)

    def look(self) -> Seen:
        _, text = self.call("flash-id")
        address = re.search(r"^MAC:\s*([0-9a-fA-F:]{17})\s*$", text, re.M)
        size = re.search(r"^Detected flash size:\s*(\d+)MB\s*$", text, re.M)
        if not address or not size:
            raise Untouched("I do not understand what the board says about itself. Nothing was "
                            "changed.")
        return Seen(address[1].upper(), int(size[1]) << 20)

    def same(self, parts: Sequence[Tuple[int, Path]], after: str = "no-reset") -> bool:
        """Does the chip hold exactly these files at these places? It computes that itself."""
        return self.call("verify-flash", *KEEP, *self._parts(parts), after=after,
                         size=sum(os.path.getsize(p) for _, p in parts) // 8)[0]

    def write(self, parts: Sequence[Tuple[int, Path]], may_stop: bool = True) -> None:
        """Write, and have the chip compare what it holds now."""
        size = sum(os.path.getsize(p) for _, p in parts)
        self.call("write-flash", "--no-progress", *KEEP, *self._parts(parts), size=size,
                  may_stop=may_stop)
        if not self.same(parts):
            raise Stop("The board did not keep what was written to it.")

    @staticmethod
    def _parts(parts) -> List[str]:
        return [str(x) for at, path in parts for x in (hex(at), path)]


# --------------------------------------------------------------------------- #
# the line
# --------------------------------------------------------------------------- #
class Line:
    """The serial line to the board at 115200 baud. Opening it may restart the board: the wires
    that esptool uses for that move when a port is opened."""

    def __init__(self, port: str) -> None:
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)    # as the dashboard does it
            a = termios.tcgetattr(self.fd)
            a[0] = a[1] = a[3] = 0
            a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            a[4] = a[5] = termios.B115200
            a[6][termios.VMIN] = a[6][termios.VTIME] = 0
            termios.tcsetattr(self.fd, termios.TCSANOW, a)
            termios.tcflush(self.fd, termios.TCIOFLUSH)            # what was said to somebody else
            self.wires(reset=False)
        except BaseException:
            os.close(self.fd)
            raise

    def __enter__(self) -> "Line":
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def wires(self, reset: bool) -> None:
        """RTS holds the board in its reset; DTR, which would choose its loader, stays off. Both
        in one call, or the board would see a wrong pair for a moment."""
        state = struct.unpack("i", fcntl.ioctl(self.fd, termios.TIOCMGET, b"\0" * 4))[0]
        state &= ~(termios.TIOCM_DTR | termios.TIOCM_RTS)
        if reset:
            state |= termios.TIOCM_RTS
        fcntl.ioctl(self.fd, termios.TIOCMSET, struct.pack("i", state))

    def restart(self) -> None:
        self.wires(reset=True)
        rest(0.2)
        self.wires(reset=False)

    def read(self) -> bytes:
        try:
            return os.read(self.fd, 4096)
        except BlockingIOError:
            return b""

    def send(self, text: str) -> None:
        os.write(self.fd, text.encode() + b"\n")


class Said(NamedTuple):
    at: float
    text: str
    frame: Optional[dict]                  # None: it is no JSON

    @property
    def kind(self) -> str:
        return str(self.frame.get("t")) if self.frame is not None else ""


class Talk:
    """What the board says, line by line."""

    def __init__(self, line: Line, stopping: Callable[[], bool] = lambda: False) -> None:
        self.line, self.stopping = line, stopping
        self.watch: Callable[[Said], None] = lambda said: None
        self.idle: Callable[[], None] = lambda: None
        self._rest = b""
        self._new: Deque[Said] = deque()
        self._look_at = 0.0                # when to look again whether somebody wants an end

    def _take(self) -> None:
        data = self.line.read()
        while data:
            self._rest += data
            data = self.line.read()
        *whole, self._rest = self._rest.split(b"\n")
        self._rest = self._rest[-65536:]
        for raw in whole:
            text = raw.decode("utf-8", "replace").strip()
            if text:
                self._new.append(Said(now(), text, frame_of(text)))

    def hear(self, seconds: float, enough: Callable[[Said], bool] = lambda said: False
             ) -> List[Said]:
        """The lines of the next seconds, or up to the first one that is ``enough``."""
        end, heard = now() + seconds, []
        while True:
            self._take()
            while self._new:
                said = self._new.popleft()
                heard.append(said)
                self.watch(said)
                if enough(said):
                    return heard
            self.idle()
            if now() >= end:
                return heard
            if now() >= self._look_at:
                self._look_at = now() + 0.5
                if self.stopping():
                    raise Stop("You asked me to stop.")
            rest(PAUSE)

    def heartbeat(self, seconds: float) -> bool:
        heard = self.hear(seconds, lambda said: said.kind == "heartbeat")
        return bool(heard) and heard[-1].kind == "heartbeat"


def frame_of(text: str) -> Optional[dict]:
    try:
        frame = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return frame if isinstance(frame, dict) else None


# --------------------------------------------------------------------------- #
# the port
# --------------------------------------------------------------------------- #
def lasting_name(port: str) -> str:
    """The name of this port that stays the same when the numbers of the ports change."""
    for link in sorted(glob.glob("/dev/serial/by-id/*")):
        if os.path.realpath(link) == os.path.realpath(port):
            return link
    return port


def find_port(names: Sequence[str]) -> str:
    """The first of these ports that is there; if none is, the only board there is."""
    for name in names:
        if name and os.path.exists(name):
            return name
    others = sorted(glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"))
    if len(others) == 1:
        return others[0]
    raise Stop(NO_BOARD)


def holders(port: str) -> Dict[int, str]:
    """The programs that have this port open: {process: its command line}."""
    device, found = os.path.realpath(port), {}
    for fd in glob.iglob("/proc/[0-9]*/fd/*"):
        try:
            if os.readlink(fd) != device:
                continue
            pid = int(fd.split("/")[2])
            words = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ")
        except (OSError, ValueError):
            continue
        if pid != os.getpid():
            found[pid] = words.decode("utf-8", "replace").strip()
    return found


class Lent:
    """The port, borrowed from the dashboard. A Sentinel that knows ``want_serial`` gives it free
    by itself and takes it back when this process is gone, whatever happened; with an older one
    the owner has to press a button."""

    def __init__(self, sentinel, port: str, say: Callable[[str], None],
                 stopping: Callable[[], bool] = lambda: False) -> None:
        self.port, self.say, self.stopping = port, say, stopping
        self.config = SimpleNamespace(root=Path(sentinel or "/nonexistent"))
        self.pressed = False               # the owner has switched the bridge off by hand
        self.state = None
        if sentinel:
            try:
                sys.path.insert(0, str(sentinel))
                from core import state
                self.state = state if hasattr(state, "want_serial") else None
            except Exception:  # noqa: BLE001  (a broken Sentinel must not stop the way back)
                self.state = None
            finally:
                sys.path.remove(str(sentinel))

    def take(self, wait: float = 600.0) -> None:
        if self.state is not None:
            self.state.want_serial(self.port, "the kit for the radio addition", self.config)
        end, told = time.monotonic() + 10, False
        while True:
            busy = holders(self.port)
            if not busy:
                return
            others = [c for c in busy.values() if "dashboard" not in c]
            if others and time.monotonic() > end:
                name = os.path.basename((others[0].split() or ["(unknown)"])[0])
                raise Stop(f"Another program uses the port of the board: {name}. End it, then "
                           "start this again.")
            if time.monotonic() > end and not told:
                told = self.pressed = True
                end = time.monotonic() + wait
                self.say("The dashboard still uses the board. Open the page ESP in the dashboard "
                         "and press Turn off beside Serial bridge. I am waiting.")
            elif time.monotonic() > end:
                raise Stop("The dashboard still uses the board, so I stop here.")
            if self.stopping():
                raise Stop("You asked me to stop.")
            time.sleep(0.25)

    def give(self, for_good: bool = True) -> None:
        """Whoever has pressed a button is asked to press it again only at the very end."""
        if self.state is not None:
            self.state.drop_serial(self.port, self.config)
        if self.pressed and for_good:
            self.pressed = False
            self.say("Now switch the bridge on again: page ESP, Turn on beside Serial bridge.")


# --------------------------------------------------------------------------- #
# the way back
# --------------------------------------------------------------------------- #
def start(talk: Talk) -> List[Said]:
    """After esptool the board waits in its loader. Opening the line may have started it already:
    then it has said something, and a second start would end a trial."""
    first = talk.hear(1.5, lambda said: True)
    if not first:
        talk.line.restart()
    return first


def runs_again(port: str, seconds: float) -> bool:
    """Start the board after esptool: does the owner's own program run, without the addition?"""
    try:
        with Line(port) as line:
            talk = Talk(line)
            heard = start(talk)
            for last in (False, True):
                heard += talk.hear(seconds, lambda said: said.kind == "heartbeat")
                heard += talk.hear(2)      # the addition says that it is there soon after its start
                kinds = {said.kind for said in heard}
                if "heartbeat" in kinds and "guard_status" not in kinds:
                    return True
                if not last:               # an addition on trial is gone after a restart
                    heard = []
                    line.restart()
    except OSError:                        # the cable is out
        pass
    return False


def switch_back(chip: Chip, folder: Folder, board: dict) -> bool:
    """Your own program is started again from now on. True when its heartbeat was heard."""
    try:
        write_switch(chip, checked(folder, board, "old_switch").read_bytes(), board)
        board["stage"] = "back"
        folder.write("board.json", board)
    except (Stop, OSError) as e:           # a program on trial goes by itself at the next start
        folder.log(f"the switch could not be written back: {e}")
    return runs_again(chip.port, board.get("starts_in", 5) + 15)


def write_switch(chip: Chip, old: bytes, board: dict) -> None:
    """The switch has two blocks: one names your own program, the kit has written the other one.
    Each write erases first, and the power may go at that moment. So the block that names your
    program comes first and is left alone when it is right, as it nearly always is: then every
    restart in between starts your program."""
    new_row_at = board["new_row_at"]
    with tempfile.TemporaryDirectory() as folder:
        for at in sorted((board["switch_at"], board["switch_at"] + BLOCK),
                         key=lambda at: at == new_row_at):
            begin = at - board["switch_at"]
            block = Path(folder) / f"switch-{at:x}.bin"
            block.write_bytes(old[begin:begin + BLOCK])
            if at == new_row_at or not chip.same([(at, block)]):
                chip.write([(at, block)], may_stop=False)


def checked(folder: Folder, board: dict, what: str) -> Path:
    """A file that board.json names, if it is still what it was when it was written."""
    path = folder / str(board.get(what))
    try:
        whole = checksum(path) == board.get(what + "_sha256")
    except OSError:                        # gone, or the card cannot read it any more
        whole = False
    if not whole:
        raise Damaged(f"A file in ~/sentinel-board is damaged or gone ({board.get(what)}), so "
                      "I change nothing.")
    return path


def at_a_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def forget_typing() -> None:
    """Before a question is shown: an Enter pressed while waiting for it is no answer to it."""
    try:
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (OSError, ValueError, termios.error):
        pass                               # no terminal: there nobody can type ahead


def says_yes(ask: Callable[[], str]) -> bool:
    """Only the whole word counts. "y" is asked once more."""
    word = ask().strip().lower()
    if word == "y":
        print("Please type the whole word yes.", flush=True)
        word = ask().strip().lower()
    return word == "yes"


def go_back(folder: Folder, chip: Chip, board: dict, say: Callable[[str], None]) -> None:
    old = checked(folder, board, "old_switch")
    already = chip.same([(board["switch_at"], old)])  # the second time, or after your own upload
    if not already:
        new = checked(folder, board, "new")
        if not chip.same([(board["place_at"], new)]):
            runs = runs_again(chip.port, 30)
            raise Stop("There is already another program on the board. Nothing was changed."
                       + ("" if runs else " I do not hear it at the moment."))
        say("Switching back to your own program.")
    if not switch_back(chip, folder, board):
        raise Stop("I do not hear your board now. " + CABLE)
    say("The board already starts your own program: heartbeat seen." if already
        else "Your old program runs again: heartbeat seen.")


def everything_back(folder: Folder, chip: Chip, board: dict, seen: Seen,
                    say: Callable[[str], None]) -> None:
    copy = checked(folder, board, "copy")
    if copy.stat().st_size != seen.size:
        raise Untouched("The copy has another size than the memory of the board. Nothing was "
                        "changed.")
    say("Writing the whole copy. This takes some minutes: leave the cable in.")
    try:
        chip.write([(0, copy)], may_stop=False)
    except Stop:
        raise Stop(f"It could not be written to the end. Start it again: {BACK} --everything"
                   ) from None
    board["stage"] = "back"
    folder.write("board.json", board)
    if not runs_again(chip.port, board.get("starts_in", 5) + 15):
        raise Stop("The whole copy is on the board, but I do not hear it. " + CABLE)
    say("The board is as it was on the day of the copy: heartbeat seen.")


def get_lock(folder: Folder, say: Callable[[str], None], wait: float = 240.0) -> int:
    lock = folder.lock()
    if lock is None:
        say("The kit is at work at this moment. I ask it to stop; it puts your old program back.")
        (folder / "stop").touch(mode=0o600)
        end = time.monotonic() + wait
        while lock is None and time.monotonic() < end:
            time.sleep(0.5)
            lock = folder.lock()
    if lock is None:
        raise Stop("The kit does not stop. " + CABLE)
    return lock


def work(folder: Folder, everything: bool, say: Callable[[str], None]) -> None:
    lock = get_lock(folder, say)
    try:
        (folder / "stop").unlink(missing_ok=True)
        bring_back(folder, everything, say)
    finally:
        os.close(lock)


def bring_back(folder: Folder, everything: bool, say: Callable[[str], None]) -> None:
    board = folder.read("board.json")
    if not board.get("copy" if everything else "stage"):
        raise Stop("The kit has changed nothing on your board. There is nothing to bring back.")
    if everything:
        forget_typing()
        say(f"This writes the copy of {board.get('copied_at', 'your board')} back: your program "
            "and all settings of that day.\n"
            "What the board has learned or stored since then is lost.\n"
            "Type yes to begin. Anything else stops, and nothing is changed.")
        if not at_a_terminal():
            raise Stop("Only a person at a terminal can say yes. Nothing was changed.")
        if not says_yes(lambda: input("> ")):
            raise Stop("Nothing was changed.")
    port = find_port([board.get("port", ""), board.get("sentinel_port", "")])
    lent = Lent(board.get("sentinel"), board.get("sentinel_port") or port, say)
    try:
        lent.take()
        say("Looking at your board. This takes about a minute.")
        chip = Chip(folder / "esptool", port, folder)
        try:
            seen = chip.look()
            if seen.address != board.get("address"):
                raise Untouched(OTHER_BOARD)
            if everything:
                everything_back(folder, chip, board, seen, say)
            else:
                go_back(folder, chip, board, say)
        except Untouched as e:
            runs_again(port, 10)
            hint = f" {USUAL_WAY}" if isinstance(e, Damaged) else ""
            raise Stop(f"{e} I have started the board again.{hint}") from None
    finally:
        lent.give()


def main(args: Sequence[str]) -> int:
    if list(args) not in ([], ["--everything"]):
        print(__doc__.split("\n\n")[1])
        return 2
    folder = Folder(Path(__file__).resolve().parent)

    def say(text: str) -> None:
        folder.log("back: " + text)
        try:
            print(text, flush=True)
        except OSError:
            pass                           # the page of the web terminal has been closed

    try:
        work(folder, bool(args), say)
        return 0
    except Stop as e:
        say(str(e))
    except (KeyboardInterrupt, EOFError):
        say(f"Stopped. Start it again to be sure that all is well: {BACK}")
    except Exception:  # noqa: BLE001  (whatever it is, the owner needs a next step)
        folder.log(traceback.format_exc())
        say("Something went wrong that I did not expect; it stands in ~/sentinel-board/log.txt. "
            + CABLE)
    return 1


if __name__ == "__main__":
    # A page of the web terminal that closes must not end this in the middle.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    sys.exit(main(sys.argv[1:]))
