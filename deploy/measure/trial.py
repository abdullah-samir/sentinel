# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The minute of try.sh: starts root's helper as systemd would, with the firmware out of a folder
of root's own, listens to it like the radar, and prints how much came. No address and no name of a
network is printed or written down."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import time
import types
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from core.radio import measure                                             # noqa: E402
from core.radio.signals import pipe                                        # noqa: E402

SECONDS = 60.0
STARTS_S = 150.0                           # so long the helper may take until the chip measures
OWN = "/run/sentinel-measure-trial"        # the firmware lies here meanwhile
BY = {1: "old way", 2: "802.11n", 3: "802.11ac"}


def helper() -> types.ModuleType:
    module = types.ModuleType("sentinel_measure")
    code = (HERE.parent / "sentinel-measure").read_text(encoding="utf-8")
    exec(compile(code, "sentinel-measure", "exec"), module.__dict__)
    return module


def wanted_sum() -> str:
    """What the firmware's checksum has to be, out of the script that makes it."""
    return re.search(r"^EXPECTED=([0-9a-f]{64})\b", (HERE / "build-firmware.sh").read_text(),
                     re.M)[1]


def iw(*args: str) -> str:
    try:
        return subprocess.run(["iw", *args], capture_output=True, text=True, timeout=30,
                              errors="replace", check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def heard(said: str) -> List[Tuple[str, str, int, float]]:
    """(address, name, MHz, dBm) of each network in what `iw ... scan` or `link` says."""
    out = []
    for part in re.split(r"^(?=BSS |Connected to )", said, flags=re.M):
        mac = re.match(r"(?:BSS|Connected to) ([0-9a-f:]{17})", part)
        name, mhz, dbm = (re.search(p, part, re.M) for p in (
            r"^\s+SSID: (.*)$", r"^\s+freq: (\d+)", r"^\s+signal: (-\d+)"))
        if mac and mhz:
            out.append((mac[1], name[1] if name else "", int(mhz[1]),
                        float(dbm[1]) if dbm else -99))
    return out


def own_channel(chip: str, adapters: List[str]) -> Tuple[Optional[int], str]:
    """Where the network that this box is in can be heard on 5 GHz."""
    names = {name for a in adapters for _, name, _, _ in heard(iw("dev", a, "link")) if name}
    there = [x for x in heard(iw("dev", chip, "scan", "passive")) if 5000 < x[2] < 5900]
    own = [x for x in there if x[1] in names]
    if not own:
        best = {}
        for _, _, mhz, dbm in there:
            best[(mhz - 5000) // 5] = max(dbm, best.get((mhz - 5000) // 5, -99))
        return None, "Nothing on 5 GHz has the name of the own network. Heard there: " + (", ".join(
            f"channel {c} at {dbm:.0f} dBm" for c, dbm in sorted(best.items())) or "nothing") + "."
    best = max(own, key=lambda x: x[3])
    return (best[2] - 5000) // 5, best[0].upper()


def listen(line: socket.socket, channel: int, seconds: float) -> dict:
    """What the radar would hear, until so many seconds of measuring are over."""
    got, senders, rows, words = bytearray(), {}, [], []
    end, ready, piece, seen = time.monotonic() + STARTS_S, None, None, 0
    line.settimeout(1)
    while time.monotonic() < end:
        try:
            data = line.recv(1 << 16)
        except socket.timeout:
            continue
        if not data:
            break
        got += data
        for kind, body in measure.messages(got):
            if kind == b"M":
                at, dbm, how, first, mac = measure.MEASURED.unpack_from(body)
                iq = measure.wave(body[measure.MEASURED.size:], piece)
                rows.append((at, mac, dbm, how, first, iq))
                senders[mac] = senders.get(mac, 0) + 1
                continue
            said = measure.json.loads(body)
            seen += said.get("seen", 0)
            if "ready" in said:
                words.append(f"Loaded and tuned in {said['took']} seconds: channel {channel}, "
                             f"{said['width']} MHz wide.")
                piece = measure.own_piece(channel, said["width"])
                if ready is None:
                    ready, end = time.monotonic(), time.monotonic() + seconds
            elif "again" in said or "no" in said:
                words.append(said.get("no") or f"Loaded again: {said['why']}")
    lasted = time.monotonic() - ready if ready else 0.0
    return {"rows": rows, "words": words, "seconds": lasted, "seen": seen, "senders": senders}


def table(result: dict, router: str) -> List[str]:
    """How much came, for each sender. Letters instead of addresses."""
    rows, seconds = result["rows"], max(result["seconds"], 1e-3)
    out = [f"Frames that the chip measured: {result['seen'] / seconds:.0f} a second; handed on "
           f"(two of one sender are at least 8 ms apart): {len(rows) / seconds:.0f} a second."]
    who = [m for m, n in sorted(result["senders"].items(), key=lambda x: -x[1])
           if n >= measure.BELIEVED]
    out.append(f"Senders: {len(who)}. Addresses that came less than {measure.BELIEVED} times "
               f"(damaged frames, mostly): {len(result['senders']) - len(who)}.")
    if who:
        out.append(f"{'':17}{'a second':>9}{'longest gap':>13}{'middle gap':>12}{'dBm':>6}  sent")
    for letter, mac in zip(letters(), who[:26]):
        mine = [r for r in rows if r[1] == mac]
        gaps = [b[0] - a[0] for a, b in zip(mine, mine[1:])]
        point = any(r[4] in (measure.CALL, measure.ANSWER) for r in mine)
        name = ("the router" if mac == bytes.fromhex(router.replace(":", "")) else "access point"
                if point else "device")
        ways = ", ".join(f"{BY.get(k, '?')} {round(100 * n / len(mine))}%" for k, n in
                         Counter(r[3] for r in mine).most_common())
        out.append(f"{letter:3}{name:14}{len(mine) / seconds:9.1f}{max(gaps):11.2f} s"
                   f"{statistics.median(gaps):10.3f} s{statistics.median(r[2] for r in mine):6.0f}"
                   f"  {ways}")
    return out


def letters() -> List[str]:
    return [chr(ord("A") + n) for n in range(26)]


def keep(path: str, result: dict) -> int:
    """The waves as the signal chain takes them, for a look at them later."""
    who: Dict[bytes, str] = {}
    first = result["rows"][0][0] if result["rows"] else 0
    many = 0
    with open(path, "wb") as file:
        for at, mac, dbm, how, _first, iq in result["rows"]:
            if result["senders"][mac] < measure.BELIEVED or iq is None:
                continue
            key = who.setdefault(mac, f"five{len(who)}")
            rate = measure.OLD_WAY if how == 1 else measure.NEW_WAY
            file.write(pipe.pack(pipe.Row(at - first, key, "t", dbm, None, None, iq, rate)))
            many += 1
    return many


def main(argv: List[str], m: Optional[types.ModuleType] = None, seconds: float = SECONDS) -> int:
    m = m or helper()
    firmware, channel, to = (*argv, "", "")[:3]
    data = Path(firmware).read_bytes()
    if hashlib.sha256(data).hexdigest() != wanted_sum():
        print("That is not the firmware that build-firmware.sh makes.", file=sys.stderr)
        return 1
    chip = m.built_in()
    why = m.in_the_way(chip) if chip else "The built-in Wi-Fi is not there."
    if why:
        print(why, "Nothing was changed.", file=sys.stderr)
        return 1
    router = "00:00:00:00:00:00"
    if channel:
        number = int(channel)
    else:
        others = [n for n in os.listdir(m.ROOT / "sys/class/net") if n != chip]
        number, router = own_channel(chip, others)
        if number is None:
            print(router, "Name the channel: try.sh FIRMWARE CHANNEL", file=sys.stderr)
            return 1
    before = m.Radio(chip).version()
    print(f"The chip is free. Channel {number}. Firmware now: {before[:60].strip()}", flush=True)
    try:
        result, back = trial(m, data, number, seconds)
    finally:
        shutil.rmtree(m.ROOT / OWN.lstrip("/"), ignore_errors=True)
    print("\n".join(result["words"]))
    if result["rows"]:
        print("\n".join(table(result, router)))
        if to:
            print(f"{keep(to, result)} waves written to {to}.")
    good = m.put_back()                                        # once more, if it was killed
    after = m.Radio(m.built_in()).version() if m.built_in() else ""
    print(f"Put back in {back:.1f} seconds. Firmware now: {after[:60].strip() or 'none'}")
    good = good and after == before
    print("All is as before." if good else "The chip is NOT as before. Restart the Pi.")
    return 0 if good and result["rows"] else 1


def trial(m: types.ModuleType, data: bytes, channel: int, seconds: float) -> Tuple[dict, float]:
    """The helper in a process of its own, as systemd starts it, and this one is the radar."""
    own = m.ROOT / OWN.lstrip("/")
    shutil.rmtree(own, ignore_errors=True)
    own.mkdir(mode=0o700, parents=True)
    (own / "firmware.bin").write_bytes(data)
    (own / "firmware.bin").chmod(0o644)
    m.FIRMWARE = str((own / "firmware.bin").relative_to(m.ROOT))
    line, theirs = socket.socketpair()
    child = os.fork()
    if child == 0:
        code = 1
        try:
            line.close()
            os.setsid()                                        # Ctrl-C is not for this one
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            m.serve(theirs)
            code = 0
        finally:
            os._exit(code)
    theirs.close()
    try:
        line.sendall(b'{"channel": %d}\n' % channel)
        result = listen(line, channel, seconds)
    except KeyboardInterrupt:
        result = {"rows": [], "words": ["Stopped."], "seconds": 0.0, "seen": 0, "senders": {}}
    except Exception as error:                                 # noqa: BLE001 - it has to go back
        result = {"rows": [], "words": [f"The trial itself failed: {error!r}"], "seconds": 0.0,
                  "seen": 0, "senders": {}}
    line.close()                                               # so it ends, and puts all back
    begun = time.monotonic()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    os.waitpid(child, 0)
    return result, time.monotonic() - begun


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
