# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""airodump-ng, only as an ear: its table of access points and devices.

It runs on an adapter that is already in monitor mode and never gets an option that sends
something. ``red.wifi_scan`` uses the parser; the radio features also use :func:`listen`, which
hands over the table once a second.

A trap in that table: the strength of a *device* is that of the last frame it sent, but its
packet count also grows when the access point only talks *to* it. So a device that cannot be
heard at all can look present and strong. To follow one device use :func:`follow`, which reports
each frame that the device itself has sent, with its own time and strength.
"""
from __future__ import annotations

import os
import select
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.oui import mac_key

PROGRAM = "airodump-ng"


class Stopped(RuntimeError):
    """Listening was broken off (a scan began, the dashboard ends): what was not heard says
    nothing. ``table``: what there was until then, after ``seconds``."""

    def __init__(self, table: "Table", seconds: float) -> None:
        super().__init__(f"broken off after {seconds:.0f} s")
        self.table, self.seconds = table, seconds


Table = Tuple[List[dict], List[dict]]


# --------------------------------------------------------------------------- #
# its CSV file
# --------------------------------------------------------------------------- #
def encryption(privacy: str) -> str:
    """The encryption as shown. '' = not known: airodump leaves the column empty for a
    network it only overheard traffic of. That is not the same as an open one."""
    p = (privacy or "").strip().upper()
    if p in ("OPN", "OPEN", "NONE"):
        return "OPEN"
    return p


def essid(value: str) -> str:
    """A network name as one printable line ('' when hidden). Anyone in range chooses it."""
    return "".join(c for c in (value or "") if c.isprintable()).strip()


def power(value: Optional[str]) -> str:
    """The signal in dBm as text, '' when unknown (airodump writes -1)."""
    text = (value or "").strip()
    return "" if text == "-1" else text


def whole(value: Optional[str]) -> Optional[int]:
    v = (value or "").strip()
    return int(v) if v.isascii() and v.isdigit() and len(v) < 10 else None


def parse_csv(text: str) -> Table:
    """An airodump-ng CSV as (access_points, clients).

    The file has an AP table (header starts "BSSID,") then a blank line then a
    station table (header starts "Station MAC,"). Columns are matched by name so
    minor airodump version differences are tolerated. Nothing is quoted in this format,
    so a network name containing commas spreads over several columns and is put together
    again. (WPS is not in this file.)"""
    lines = [ln.rstrip("\r") for ln in (text or "").splitlines()]
    ap_hdr = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("BSSID,")), None)
    st_hdr = next((i for i, ln in enumerate(lines)
                   if ln.lstrip().startswith("Station MAC,")), None)

    def section(start: Optional[int], name_column: str) -> List[Dict[str, str]]:
        if start is None:
            return []
        header = [h.strip().lower() for h in lines[start].split(",")]
        rows = []
        for ln in lines[start + 1:]:
            if not ln.strip():
                break                  # blank line terminates the table
            vals = ln.split(",")
            extra = len(vals) - len(header)
            if extra > 0 and name_column in header:
                at = header.index(name_column)
                vals[at:at + extra + 1] = [",".join(vals[at:at + extra + 1])]
            vals = [v.strip() for v in vals] + [""] * (len(header) - len(vals))
            rows.append(dict(zip(header, vals)))
        return rows

    aps = [{"bssid": r["bssid"], "essid": essid(r.get("essid", "")),
            "channel": (r.get("channel", "") or "").strip(),
            "encryption": encryption(r.get("privacy", "")), "cipher": r.get("cipher", ""),
            "auth": r.get("authentication", ""), "signal": power(r.get("power")),
            "beacons": whole(r.get("# beacons"))}
           for r in section(ap_hdr, "essid") if r.get("bssid")]
    clients = [{"mac": r["station mac"], "bssid": r.get("bssid", ""),
                "signal": power(r.get("power")), "packets": whole(r.get("# packets"))}
               for r in section(st_hdr, "probed essids") if r.get("station mac")]
    return aps, clients


# --------------------------------------------------------------------------- #
# listening
# --------------------------------------------------------------------------- #
def _as_root(args: List[str]) -> List[str]:
    if os.geteuid() == 0:
        return args
    return ["sudo", "-n", shutil.which(args[0]) or f"/usr/sbin/{args[0]}", *args[1:]]


def _table(folder: Path) -> Table:
    for path in sorted(folder.glob("ears-*.csv")):
        try:
            return parse_csv(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return [], []


def listen(iface: str, seconds: float, channels: Sequence[int],
           stopping: Callable[[], bool] = lambda: False,
           each: Optional[Callable[[Table], None]] = None, *,
           start: Callable[..., subprocess.Popen] = subprocess.Popen,
           sleep: Callable[[float], None] = time.sleep,
           mono: Callable[[], float] = time.monotonic) -> Table:
    """Listen on ``channels`` (one of them: it stays there) and return the last table. ``each``
    gets it about once a second meanwhile. Raises :class:`Stopped` when ``stopping()`` has
    ended it early, ``RuntimeError`` when airodump-ng is missing or ends by itself."""
    if not channels or not all(isinstance(c, int) and 1 <= c <= 14 for c in channels):
        raise ValueError("channels are numbers from 1 to 14")
    folder = Path(tempfile.mkdtemp(prefix="sentinel-ears-"))
    args = _as_root([PROGRAM, "--output-format", "csv", "--write-interval", "1", "-w",
                     str(folder / "ears"), "-c", ",".join(map(str, channels)), iface])
    try:
        try:
            proc = start(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
        except OSError as e:
            raise RuntimeError(f"{PROGRAM} cannot be started: {e.strerror or e}") from e
        began, ended, stopped = mono(), None, False
        end = began + seconds
        try:
            while mono() < end:
                stopped = stopping()
                if stopped:
                    break
                sleep(min(1.0, max(0.05, end - mono())))
                ended = proc.poll()
                if ended is not None:
                    break
                if each is not None:
                    each(_table(folder))
        finally:
            _end(proc)
        table = _table(folder)
        if ended is not None and not any(table):
            raise RuntimeError(f"{PROGRAM} ended by itself (code {ended})")
        if stopped:
            raise Stopped(table, mono() - began)
        return table
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def follow(iface: str, mac: str, stopping: Callable[[], bool],
           each: Callable[[float, int], None], *,
           start: Callable[..., subprocess.Popen] = subprocess.Popen) -> None:
    """Call ``each(epoch, dBm)`` for every frame that ``mac`` itself sends, until
    ``stopping()``. tshark reads the headers only; the adapter must be on the right channel.
    Raises ``RuntimeError`` when tshark is missing or ends by itself."""
    if not mac_key(mac):
        raise ValueError("not a hardware address")
    args = ["tshark", "-i", iface, "-n", "-l", "-Q", "-s", "64", "-M", "20000", "-f",
            f"wlan addr2 {mac_key(mac).lower()}", "-T", "fields", "-E", "separator=/t",
            "-e", "frame.time_epoch", "-e", "radiotap.dbm_antsignal"]
    try:
        proc = start(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL)
    except OSError as e:
        raise RuntimeError(f"tshark cannot be started: {e.strerror or e}") from e
    try:
        rest = b""
        while not stopping():
            if not select.select([proc.stdout], [], [], 0.25)[0]:
                continue
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError(f"tshark ended by itself (code {proc.poll()})")
            *lines, rest = (rest + data).split(b"\n")
            for line in lines:
                heard = _heard(line)
                if heard:
                    each(*heard)
    finally:
        _end(proc)
        proc.stdout.close()


def _heard(line: bytes) -> Optional[Tuple[float, int]]:
    """(epoch, dBm) of one line; a frame can carry one strength per antenna: the first counts."""
    at, _, dbm = line.decode("ascii", "replace").strip().partition("\t")
    try:
        strength = int(dbm.split(",")[0])
        return (float(at), strength) if -127 <= strength < 0 else None
    except ValueError:
        return None


def _end(proc: subprocess.Popen) -> None:
    """SIGINT, which sudo passes on: airodump writes its last table and lets the adapter go."""
    for how, patience in ((signal.SIGINT, 4), (signal.SIGINT, 3), (signal.SIGTERM, 3)):
        if proc.poll() is not None:
            return
        try:
            proc.send_signal(how)
            proc.wait(timeout=patience)
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return
