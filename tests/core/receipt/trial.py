# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The parts of trial.sh: scans in a closed network, and what their receipts have to say.

    start    is the witness ready in time, also when the box has a lot to do?
    rates    nmap at 300, 3,000 and 12,000 packets a second, against the other end of the cable
    who      the scan's own packets, its threads, nmap through sudo, short programs, the kernel's
             packets for it; and others that send at the same time
    odd      cut packets, big packets, more targets than the table holds, a card that comes later
    trouble  a killed scan, a killed witness, two scans, hostile questions, a stopped service
    groups   a scan from the command line, and one that may not have a group
    cost     what the counting costs for each packet
    run      a real `sentinel run`, and one that is stopped with Ctrl-C
    left     nothing of all that is left in the kernel
"""
from __future__ import annotations

import collections
import ctypes
import glob
import importlib.machinery
import importlib.util
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from core import receipt
from core.config import Config
from core.events import EventBus
from core.receipt import run as receipt_run

ENV = os.environ
PLACE, WHO = ENV.get("PLACE", ""), ENV.get("WHO", "")
UNIT = ENV.get("UNIT", "sentinel-witness-test")
NET, BOX = "192.168.77.0/24", "192.168.77.10"
wrong = 0


def check(what: str, ok: bool, more="") -> None:
    global wrong
    wrong += not ok
    print(f"  {'ok   ' if ok else 'WRONG'} {what}{'  ' + str(more) if more != '' else ''}", flush=True)


def got() -> int:
    """What the other end of the cable has received."""
    with open(f"/proc/{ENV['GUEST']}/net/dev", encoding="ascii") as f:
        return int(next(r.split()[2] for r in f if r.split()[0] == "eth0:"))


def begin(events=None, scope=(NET,)):
    r = receipt.begin(Config(root=Path(PLACE) / "root"), "trial", scope, events, connected=[NET])
    r.waited = receipt_run.boot_clock() - r._asked
    return r


def udp(ip: str, n: int, port: int = 9999, pause: float = 0.0005) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(n):
            s.sendto(b"x", (ip, port))
            time.sleep(pause)


def sh(*argv: str, **more):
    return subprocess.run(argv, stdout=-3, stderr=-3, check=False, **more)


def nmap(*argv: str):
    return sh("sudo", "-n", "/usr/bin/nmap", "-n", *argv)


def units() -> dict:
    """The witnesses that are at work: unit -> process."""
    said = subprocess.run(["systemctl", "list-units", "--no-legend", "--plain", UNIT + "@*"],
                          capture_output=True, text=True, check=False).stdout
    out = {}
    for name in (r.split()[0] for r in said.splitlines() if r.strip()):
        out[name] = int(subprocess.run(["systemctl", "show", "-P", "MainPID", name],
                                       capture_output=True, text=True, check=False).stdout or 0)
    return out


def witness_time() -> float:
    """Processor time of the witness so far, in seconds."""
    for name in units():
        said = subprocess.run(["systemctl", "show", "-P", "CPUUsageNSec", name],
                              capture_output=True, text=True, check=False).stdout.strip()
        if said.isdigit():
            return int(said) / 1e9
    return 0.0


def groups() -> list:
    return glob.glob("/sys/fs/cgroup/**/sentinel-scan-*", recursive=True)


def add_up(record: dict) -> bool:
    """Do the parts of the total make the total?"""
    t = record["total"]
    return t["packets"] == record["lost"] + sum(
        t[k] for k in ("to_devices", "to_empty", "to_all", "lookups", "outside")) \
        == sum(record["kinds"].values())


def card_of(record: dict) -> int:
    return next(c["counted"] for c in record["cards"] if c["iface"] == "eth0")


def same(record: dict, other_end: int, what: str, after: int = 0) -> None:
    """``after``: the other end is read a while after the receipt was closed. The kernel may have
    sent so many packets of its own since then (it asks again who has an address)."""
    (card,) = [c for c in record["cards"] if c["iface"] == "eth0"]
    others = [(o["label"], o["packets"]) for o in record["own"]]
    everything = record["total"]["packets"] + sum(o["packets"] for o in record["own"])
    check(f"{what}: our count, the card and the other end agree",
          everything == card["counted"] == card["card"]
          and 0 <= other_end - everything <= after,
          f"{everything:,} = {card['counted']:,} = {card['card']:,} = {other_end:,}; not the scan's: {others}")
    check(f"{what}: the parts add up", add_up(record))


# ------------------------------------------------------------------------------------------------
def start() -> None:
    for busy in (0, 4):
        others = [subprocess.Popen([sys.executable, "-c", "while True: pass"]) for _ in range(busy)]
        waited, late = [], 0
        for _ in range(12):
            r = begin()
            nmap("-sS", "-Pn", "-p", "1-50", "--max-retries", "0", "192.168.77.20")
            record = r.finish()
            waited.append(r.waited)
            if record["state"] == "none":
                late += 1
            elif record["kinds"]["knock"] != 50:
                check("a receipt that has all of nmap's packets", False, record["kinds"])
        for p in others:
            p.kill()
            p.wait()
        check(f"{busy} other programs at full speed: a whole receipt, or none", max(waited) < 1.5,
              f"{12 - late} of 12 receipts; waited {min(waited):.2f} to {max(waited):.2f} s, "
              f"in the middle {sorted(waited)[6]:.2f}")


def rates() -> None:
    for rate in (300, 3000, 12000):
        before = got()
        r = begin()
        mine = time.process_time()
        nmap("-PR", "-sS", "-p", "1-20000", "--min-rate", str(rate), "--max-rate", str(rate),
             "--host-timeout", "5s", "192.168.77.20-23")
        time.sleep(1.1)
        spent = witness_time()
        t = time.monotonic()
        record = r.finish()
        ended = time.monotonic() - t
        same(record, got() - before, f"{rate:,} a second")
        t = record["total"]
        by = {p["name"]: p["packets"] for p in record["programs"]}
        check("all of it was the scan's, by nmap", record["state"] == "ok"
              and by["nmap"] >= t["packets"] - 20 and card_of(record) - t["packets"] < 5, by)
        print(f"        fastest second {t['busiest']['packets']:,}; waited {r.waited * 1000:.0f} ms at the "
              f"beginning and {ended * 1000:.0f} at the end; processor: witness {spent:.2f} s, "
              f"scan's process {time.process_time() - mine:.2f} s, in {record['seconds']} s")


# ------------------------------------------------------------------------------------------------
def who() -> None:
    begun, over = threading.Event(), threading.Event()

    def pages():                                            # the same process, not the scan
        begun.wait()
        udp("192.168.77.22", 200)
        sh("ping", "-c", "7", "-i", ".05", "192.168.77.22")
        udp("192.168.77.20", 11)
        over.wait()

    record = {}
    before = got()

    def scan():
        r = begin()
        begun.set()
        udp("192.168.77.20", 100)
        helpers = [threading.Thread(target=udp, args=("192.168.77.20", 50)) for _ in range(2)]
        [h.start() for h in helpers]
        [h.join() for h in helpers]
        nmap("-sS", "-Pn", "-p", "1-300", "--max-retries", "0", "192.168.77.21")
        sh("ping", "-c", "5", "-i", ".05", "192.168.77.21")
        for _ in range(20):                                 # programs that live a moment
            sh("bash", "-c", "echo x > /dev/udp/192.168.77.23/9999")
        for port in (80, 81, 82):                           # a door that is closed
            with socket.socket() as s:
                s.connect_ex(("192.168.77.23", port))
        for ip in ("192.168.77.98", "192.168.77.99"):       # nobody has these addresses
            with socket.socket() as s:
                s.settimeout(3.5)
                s.connect_ex((ip, 80))
        udp("192.0.2.1", 3, 9)                              # beyond the router
        udp("192.0.2.1", 2, 53)                             # a question for a name
        udp("192.168.77.255", 0)
        pool = threading.Thread(target=late, daemon=True)   # outlives the scan
        pool.start()
        time.sleep(1.2)
        record.update(r.finish())
        go_on.set()
        pool.join()

    go_on = threading.Event()

    def late():
        go_on.wait()
        with open("/proc/thread-self/cgroup", encoding="ascii") as f:
            record["late"] = f.read()

    threads = [threading.Thread(target=scan), threading.Thread(target=pages)]
    threads[0].start()
    threads[1].start()
    begun.wait()
    subprocess.run([sys.executable, "-c", "import socket\ns = socket.socket(2, 2)\n"
                    "for i in range(40): s.sendto(b'x', ('192.168.77.21', 9999))"], check=False)
    time.sleep(.5)
    threads[0].join()
    over.set()
    threads[1].join()
    same(record, got() - before, "everybody together")
    device = {d["ip"]: d for d in record["devices"]}
    names = {p["name"]: p["packets"] for p in record["programs"]}

    def kinds(ip):
        return {k: n for k, n in device[ip]["kinds"].items() if n and k != "who_has"}
    check("the scan's own 100 and its two threads' 2 x 50", kinds("192.168.77.20") == {"udp": 200},
          kinds("192.168.77.20"))
    check("nmap through sudo 300, ping 5", kinds("192.168.77.21") == {"knock": 300, "ping": 5},
          kinds("192.168.77.21"))
    check("20 programs that lived a moment, 3 closed doors",
          kinds("192.168.77.23") == {"udp": 20, "knock": 3}, kinds("192.168.77.23"))
    check("the other thread's packets are not the scan's", "192.168.77.22" not in device)
    check("they are the box's own", device["192.168.77.20"]["others"] >= 11
          and device["192.168.77.21"]["others"] >= 40,
          [(o["label"], o["packets"]) for o in record["own"]])
    check("two empty addresses, asked by the kernel for the scan",
          record["empty"]["addresses"] == 2 and record["empty"]["packets"] >= 2, record["empty"])
    check("3 packets left the network, 2 questions for names",
          [(o["address"], o["port"], o["packets"]) for o in record["outside"]]
          == [("192.0.2.1", 9, 3)] and record["total"]["lookups"] == 2, record["verdict"])
    check("the programs", names.get("nmap", 0) >= 300 and names.get("ping") == 5
          and names.get("bash") == 20, names)
    check("a thread that outlives the scan is back in its old place",
          "sentinel-scan" not in record["late"])


# ------------------------------------------------------------------------------------------------
def few(events=None):
    """A scan with a witness whose table holds only 500 lines."""
    ENV["SENTINEL_WITNESS_SOCKET"] = f"/run/{UNIT}few.sock"
    try:
        return begin(events)
    finally:
        ENV["SENTINEL_WITNESS_SOCKET"] = f"/run/{UNIT}.sock"


def odd() -> None:
    before = got()
    r = begin()
    nmap("-sS", "-Pn", "-f", "-p", "1-50", "--max-retries", "0", "192.168.77.20")
    record = r.finish()
    same(record, got() - before, "cut packets (nmap -f)")
    d = {x["ip"]: x for x in record["devices"]}["192.168.77.20"]
    check("50 ports, 3 pieces each", d["kinds"]["tcp"] + d["kinds"]["knock"] == 150, d["kinds"])

    server = subprocess.Popen(["nsenter", f"--net=/proc/{ENV['GUEST']}/ns/net", sys.executable, "-c",
                               "import socket\ns = socket.create_server(('192.168.77.20', 7000))\n"
                               "print('up', flush=True)\nc = s.accept()[0]\n"
                               "while c.recv(1 << 20): pass"], stdout=-1)
    server.stdout.readline()
    before = got()
    r = begin()
    with socket.create_connection(("192.168.77.20", 7000)) as s:
        s.sendall(b"x" * 3_000_000)
    server.wait()
    time.sleep(.2)
    record = r.finish()
    server.stdout.close()
    (card,) = record["cards"]
    check("3 MB over one connection: the big packets count as the pieces they are cut into",
          record["total"]["packets"] > 3_000_000 / 1500,
          f"{record['total']['packets']:,} packets, {record['total']['bytes']:,} bytes; this cable "
          f"passes them on uncut, so the card says {card['card']:,}")

    def far(n):                                             # that many addresses beyond the router
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP) as s:
            for i in range(n):
                s.sendto(b"\0" * 8, (f"10.9.{i // 250}.{i % 250 + 1}", 0))
        time.sleep(1.2)

    before = got()
    r = begin()
    mine = time.process_time()
    far(25_000)
    spent = witness_time()
    record = r.finish()
    same(record, got() - before, "25,000 different targets")
    check("each was noted by its address", record["state"] == "ok" and record["lost"] == 0,
          f"fastest second {record['total']['busiest']['packets']:,}; processor: witness {spent:.2f} s, "
          f"scan's process {time.process_time() - mine:.2f} s, sending included")

    before = got()
    r = few()
    far(6000)
    record = r.finish()
    same(record, got() - before, "6,000 targets, room for 500")
    check("the rest is counted without an address, and it says so", record["state"] == "partly"
          and 0 < record["lost"] < 6000 and record["total"]["packets"] >= 6000,
          f"{record['lost']:,} without an address. {record['why']}")

    # Somebody behind the box, as on its hotspot, talks to the device that is being scanned.
    inner = ("ip", "netns", "exec", "rcinner")
    for argv in (("ip", "netns", "add", "rcinner"),
                 ("ip", "link", "add", "spot0", "type", "veth", "peer", "name", "eth0", "netns", "rcinner"),
                 ("ip", "addr", "add", "192.168.79.1/24", "dev", "spot0"), ("ip", "link", "set", "spot0", "up"),
                 (*inner, "ip", "addr", "add", "192.168.79.2/24", "dev", "eth0"),
                 (*inner, "ip", "link", "set", "eth0", "up"),
                 (*inner, "ip", "route", "add", "default", "via", "192.168.79.1"),
                 ("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")):
        sh(*argv)
    r = begin()
    udp("192.168.77.20", 50)
    before = got()
    sh(*inner, sys.executable, "-c", "import socket\ns = socket.socket(2, 2)\n"
       "for i in range(40): s.sendto(b'x', ('192.168.77.20', 9999))")
    time.sleep(.2)
    passed = got() - before
    record = r.finish()
    d = {x["ip"]: x for x in record["devices"]}["192.168.77.20"]
    check("40 packets that the box only passed on are not the scan's", passed >= 40
          and d["kinds"]["udp"] == 50 and d["others"] >= 40, (passed, d["kinds"], d["others"]))
    sh("ip", "netns", "del", "rcinner")

    r = begin()
    time.sleep(1.2)
    sh("ip", "link", "add", "later0", "type", "dummy")
    sh("ip", "addr", "add", "192.168.78.1/24", "dev", "later0")
    sh("ip", "link", "set", "later0", "arp", "off", "up")
    time.sleep(1.3)
    udp("192.168.78.5", 25)
    time.sleep(1.2)
    sh("ip", "link", "del", "later0")
    time.sleep(1.2)
    udp("192.168.77.20", 10)
    record = r.finish()
    cards = {c["iface"]: (c["counted"], c["card"]) for c in record["cards"]}
    check("a card that came later and went again", cards.get("later0") == (25, 25)
          and record["state"] == "ok", (cards, record["why"]))


# ------------------------------------------------------------------------------------------------
CLIENT = """
import sys, time, subprocess, threading, socket
from tests.core.receipt import trial
r = trial.begin()
p = subprocess.Popen(["sudo", "-n", "/usr/bin/nmap", "-n", "-sS", "-Pn", "-p", "1-60000", "--max-rate", "500", "192.168.77.20"], stdout=-3)
time.sleep(1.5)
print("scanning", flush=True)
time.sleep(60)
"""


def client(**more) -> subprocess.Popen:
    """Another process that scans, as the user of the dashboard."""
    p = subprocess.Popen([sys.executable, "-c", CLIENT], stdout=subprocess.PIPE, user=WHO,
                         group=WHO, extra_groups=[], **more)
    p.stdout.readline()
    return p


def raw(said: bytes, wait: float = 3.0) -> bytes:
    """Talk to the witness by hand."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(wait)
        s.connect(ENV["SENTINEL_WITNESS_SOCKET"])
        try:
            s.sendall(said)
            return s.recv(1000)
        except (TimeoutError, ConnectionResetError, BrokenPipeError) as e:
            return type(e).__name__.encode()


def quiet(what: str) -> None:
    """Soon after the end nothing may be left."""
    end = time.monotonic() + 5
    while time.monotonic() < end and (groups() or units() or in_kernel()):
        time.sleep(.05)
    check(f"{what}: nothing is left", not (groups() or units() or in_kernel()),
          f"after {5 - end + time.monotonic():.1f} s")


def trouble() -> None:
    p = client()
    check("a scan of another process has its group", len(groups()) == 1 and len(in_kernel()) >= 4,
          sorted(in_kernel()))
    p.kill()                                                # the scan dies; its nmap goes on
    p.wait()
    p.stdout.close()
    quiet("a killed scan, whose nmap still runs")
    check("that nmap still runs, and was not harmed", len(nmaps()) == 1)
    for pid in nmaps():
        os.kill(pid, signal.SIGKILL)

    record = {}
    r = begin()
    udp("192.168.77.20", 50)
    time.sleep(2.2)
    for pid in units().values():
        os.kill(pid, signal.SIGKILL)
    time.sleep(1)
    t = time.monotonic()
    udp("192.168.77.20", 50)
    record = r.finish()
    check("a killed witness: the scan goes on, and the receipt says so", record["state"] == "partly"
          and record["total"]["packets"] >= 50 and time.monotonic() - t < .5, record["why"])
    quiet("a killed witness")

    results = {}

    def one(n):
        r = begin()
        udp(f"192.168.77.{20 + n}", 100 * (n + 1))
        time.sleep(1.1)
        results[n] = r.finish()
    pair = [threading.Thread(target=one, args=(n,)) for n in range(2)]
    [x.start() for x in pair]
    [x.join() for x in pair]
    check("two scans at the same time, each with its own numbers",
          [results[n]["devices"][0]["kinds"]["udp"] for n in range(2)] == [100, 200]
          and all(len(results[n]["devices"]) == 1 for n in range(2)))
    quiet("two scans")

    other = subprocess.Popen(["sleep", "20"])
    for what, said in (("nonsense", b"\0\xff{[nonsense\n"), ("a list", b"[1]\n"), ("nothing", b"{}\n"),
                       ("a deep nest", b"[" * 150 + b"\n"), ("a truth", b'{"thread": true}\n'),
                       ("process 1", b'{"thread": 1}\n'), ("a path", b'{"thread": "../1"}\n'),
                       ("less than zero", b'{"thread": -1}\n'), ("a big number", b'{"thread": 1e99}\n'),
                       ("another process", b'{"thread": %d}\n' % other.pid),
                       ("no end", b"x" * 100_000)):
        answer = raw(said)
        check(f"hostile: {what}", b'"no"' in answer or b"Error" in answer or answer == b"",
              answer[:80])
        time.sleep(.2)
    other.kill()
    other.wait()
    t = time.monotonic()
    answer = raw(b"", 5)
    check("hostile: says nothing, and is sent away", answer == b"", f"{time.monotonic() - t:.1f} s")
    quiet("hostile questions")

    lines = [socket.socket(socket.AF_UNIX) for _ in range(12)]
    for s in lines:                                         # more than are let in
        s.settimeout(3)
        s.connect(ENV["SENTINEL_WITNESS_SOCKET"])
    time.sleep(1)
    r = begin()
    udp("192.168.77.20", 20)
    record = r.finish()
    check("somebody holds all places: the scan does not wait", r.waited < 1.4, record.get("why"))
    [s.close() for s in lines]
    time.sleep(3)
    r = begin()
    udp("192.168.77.20", 20)
    record = r.finish()
    check("afterwards the way in is open again", record["state"] == "ok", f"{r.waited:.2f} s")
    quiet("a crowd")

    # A dashboard that is stopped and started again while it scans.
    unit = "rctrial-dash"
    argv = ["systemd-run", "--quiet", "--collect", f"--unit={unit}", "-p", f"User={WHO}", "-p",
            "NetworkNamespacePath=/run/netns/rcbox", "-p", f"WorkingDirectory={os.getcwd()}",
            *[f"-E{k}={ENV[k]}" for k in ("PYTHONPATH", "SENTINEL_WITNESS_SOCKET", "PLACE", "GUEST",
                                          "PYTHONDONTWRITEBYTECODE")], sys.executable, "-c", CLIENT]
    for turn in ("first", "second"):
        subprocess.run(argv, check=True)
        time.sleep(3.5)
        check(f"a service that scans ({turn} time)", len(groups()) == 1 and len(nmaps()) == 1)
        t = time.monotonic()
        subprocess.run(["systemctl", "stop", unit], check=True)
        check("it stops as fast as ever, with all it had started", time.monotonic() - t < 2
              and gone(), f"{time.monotonic() - t:.2f} s")
        quiet("the service")


def gone() -> bool:
    """Has every nmap ended? Its last trace goes a moment after it."""
    time.sleep(.3)
    return not nmaps()


def nmaps() -> list:
    """The nmaps of this trial: only those in its own closed network. A real scan of this machine
    is in another one, and must be neither counted nor stopped."""
    here, found = os.readlink("/proc/self/ns/net"), []
    assert here != os.readlink("/proc/1/ns/net"), "not in the closed network of the trial"
    for folder in Path("/proc").glob("[0-9]*"):
        try:
            if ((folder / "comm").read_text() == "nmap\n"
                    and os.readlink(folder / "ns" / "net") == here):
                found.append(int(folder.name))
        except OSError:                                     # it has just ended
            pass
    return found


# ------------------------------------------------------------------------------------------------
def groups_() -> None:
    """Run as root: how a scan fares in other places of the tree of groups."""
    code = ("from tests.core.receipt import trial\nimport json\nr = trial.begin()\n"
            "trial.udp('192.168.77.20', 30)\nx = r.finish()\n"
            "print(json.dumps([x['state'], x['why'], x.get('total', {}).get('packets')]))")

    def ask(*prefix):
        p = subprocess.run([*prefix, sys.executable, "-c", code], capture_output=True, text=True,
                           check=False)
        return json.loads(p.stdout or "null") or p.stderr[-500:]

    uid = subprocess.run(["id", "-u", WHO], capture_output=True, text=True, check=True).stdout.strip()
    user = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    if os.path.isdir(user):                                 # as from tmux or a user's service
        mine = f"{user}/rctrial-{os.getpid()}.scope"
        os.mkdir(mine)
        owner = os.stat(user)
        for f in ("", "/cgroup.procs", "/cgroup.threads", "/cgroup.subtree_control"):
            os.chown(mine + f, owner.st_uid, owner.st_gid)
        said = ask("sh", "-c", f'echo $$ > {mine}/cgroup.procs; exec setpriv --reuid={WHO} '
                   f'--regid={WHO} --init-groups "$0" "$@"')
        check("a scan from the command line of a user who is signed in", said[0] == "ok"
              and said[2] >= 30, said)
        os.rmdir(mine)
    top = f"/sys/fs/cgroup/rctrial-{os.getpid()}"
    os.mkdir(top)
    os.mkdir(top + "/below")
    sleeper = subprocess.Popen(["sh", "-c", f"echo $$ > {top}/below/cgroup.procs; exec sleep 20"])
    time.sleep(.2)
    said = ask("sh", "-c", f'echo $$ > {top}/cgroup.procs; exec "$0" "$@"')
    check("a scan whose place may not have a group below it: no receipt, and the reason",
          said[0] == "none" and "told apart" in said[1], said)
    sleeper.kill()
    sleeper.wait()
    os.rmdir(top + "/below")
    os.rmdir(top)
    said = ask("nsenter", "--net=/proc/1/ns/net")
    check("a scan in another network than the witness", said[0] == "none"
          and "network of its own" in said[1], said)
    quiet("groups")


# ------------------------------------------------------------------------------------------------
def witness_program():
    loader = importlib.machinery.SourceFileLoader(
        "witness", str(Path(__file__).parents[3] / "deploy" / "sentinel-witness"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("witness", loader))
    loader.exec_module(module)
    return module


def programs() -> list:
    """Our programs in the kernel: (name, nanoseconds spent, times called)."""
    w, found, number = witness_program(), [], 0
    while True:
        try:
            block = w.bpf(11, struct.pack("=2I", number, 0))[1]                # the next one
            number = struct.unpack_from("=I", block, 4)[0]
            fd = w.bpf(13, struct.pack("=I", number))[0]
        except OSError:                                     # that was the last one
            break
        info = ctypes.create_string_buffer(232)
        w.bpf(15, struct.pack("=2IQ", fd, len(info), ctypes.addressof(info)))
        os.close(fd)
        name = info.raw[64:80].split(b"\0")[0].decode("ascii", "replace")
        if name.startswith("receipt_"):
            found.append((name, *struct.unpack_from("=2Q", info.raw, 192)))
    return found


def in_kernel() -> list:
    return [p[0] for p in programs()]


def cost() -> None:
    w = witness_program()
    stats = w.bpf(32, struct.pack("=I", 0))[0]              # the kernel measures its programs
    ports = ("-sS", "-Pn", "-p", "1-30000", "--min-rate", "12000", "--max-rate", "12000",
             "--max-retries", "0", "192.168.77.20")
    times = {False: [], True: []}
    for with_receipt in (False, True) * 3:
        r = begin() if with_receipt else None
        t = time.monotonic()
        nmap(*ports)
        times[with_receipt].append(time.monotonic() - t)
        if r and len(times[True]) == 3:
            for name, spent, calls in sorted(programs()):
                if calls:
                    check(f"{name}: {spent / calls / 1000:.2f} microseconds for each of "
                          f"{calls:,}", spent / calls < 20_000)
        if r:
            r.finish()
    os.close(stats)
    a, b = (min(times[k]) for k in (False, True))
    check("30,000 ports at 12,000 a second take as long as without", b < a * 1.1,
          f"{a:.2f} s without, {b:.2f} s with a receipt (the best of three)")


# ------------------------------------------------------------------------------------------------
SCAN = """
import sys
from pathlib import Path
from core.config import Config
from core.orchestrator import run_workflow
run_workflow("quick_recon", "192.168.77.20/30", config=Config(root=Path(sys.argv[1]), nmap_privileged=True))
"""


def run() -> None:
    """The whole thing: a scan by the orchestrator, as the user of the dashboard."""
    root = Path(PLACE) / "root"
    for name in ("workflows", "detections"):
        (root / name).symlink_to(Path.cwd() / name)
    results = root / "data" / "results"
    argv = [sys.executable, "-c", SCAN, str(root)]
    before = got()
    p = subprocess.run(argv, capture_output=True, text=True, check=False)
    other_end = got() - before
    first = max(results.glob("*.json"), key=os.path.getmtime, default=None)
    if first is None:
        check("a run", False, p.stdout[-600:] + p.stderr[-600:])
        return
    record = json.loads(first.read_text())["stats"]["receipt"]
    same(record, other_end, "quick_recon", after=3)
    print("       ", {k: record[k] for k in ("state", "why", "verdict", "seconds", "programs",
                                             "steps", "total", "empty", "outside", "own")})
    before, until = got(), time.monotonic() + 30
    p = subprocess.Popen(argv, stdout=-3, stderr=-3)
    while not (receipt.live(Config(root=root)) or {}).get("packets") and time.monotonic() < until:
        time.sleep(.02)                                     # until it has begun to send
    p.send_signal(signal.SIGINT)
    p.wait()
    last = max(results.glob("*.json"), key=os.path.getmtime)
    stats = json.loads(last.read_text())["stats"]
    check("Ctrl-C: the run ends with its receipt", last != first and stats["status"] == "stopped"
          and stats["receipt"]["state"] == "ok" and stats["receipt"]["total"]["packets"] > 0,
          (stats["status"], stats["receipt"]["state"], stats["receipt"].get("why"), stats["receipt"].get("total")))
    same(stats["receipt"], got() - before, "stopped with Ctrl-C", after=3)


def six() -> None:
    """The same with IPv6. It is off in the other parts: the kernel then says a lot by itself."""
    there = ["nsenter", f"--net=/proc/{ENV['GUEST']}/ns/net"]
    for where, ip in (([], "10"), (there, "20")):
        sh(*where, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=0",
           "net.ipv6.conf.default.disable_ipv6=0", "net.ipv6.conf.eth0.disable_ipv6=0")
        sh(*where, "ip", "addr", "add", f"fd00:77::{ip}/64", "dev", "eth0", "nodad")
    time.sleep(2.5)
    before = got()
    r = begin(scope=(NET, "fd00:77::/64"))

    def send(ip: str, n: int, port: int = 9999) -> None:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex("eth0"))
            for _ in range(n):
                s.sendto(b"x", (ip, port))
    send("fd00:77::20", 100)
    send("ff02::fb", 3, 5353)
    send("fd00:77::99", 1)                                  # nobody is there
    nmap("-6", "-sS", "-Pn", "-p", "1-200", "--max-retries", "0", "fd00:77::20")
    sh("ping", "-6", "-c", "4", "-i", "0.2", "fd00:77::20")
    time.sleep(3.5)
    record = r.finish()
    same(record, got() - before, "IPv6", after=1)
    d = {x["ip"]: x for x in record["devices"]}["fd00:77::20"]
    check("100 of our own, 200 knocks of nmap, 4 pings", d["kinds"]["udp"] == 100
          and d["kinds"]["knock"] == 200 and d["kinds"]["ping"] == 4, d["kinds"])
    check("3 for everybody, and nothing left the network", record["total"]["to_all"] == 3
          and record["total"]["outside"] == 0, record["total"])
    check("who has the address where nobody is: asked for the scan",
          record["empty"] == {"addresses": 1, "packets": record["kinds"]["who_has"]
                              - d["kinds"]["who_has"]} and record["empty"]["packets"] >= 1,
          record["empty"])


TRYOUT = """
import json, sys
from pathlib import Path
from core.config import Config
from core.receipt import tryout
print(json.dumps(tryout.run(Config(root=Path(sys.argv[1])))))
"""


def tryout() -> None:
    """`sentinel receipt test`, as the user of the dashboard, while somebody else sends, too."""
    noise = subprocess.Popen(["ping", "-q", "-i", "0.02", "192.168.77.21"], stdout=-3)
    t = time.monotonic()
    p = subprocess.run([sys.executable, "-c", TRYOUT, str(Path(PLACE) / "root")],
                       capture_output=True, text=True, check=False)
    took = time.monotonic() - t
    noise.kill()
    noise.wait()
    said = json.loads(p.stdout) if p.returncode == 0 else {"ok": False, "lines": [p.stderr[-900:]]}
    for line in said["lines"]:
        print("       ", line)
    check("the trial of the box itself", said["ok"], f"{took:.1f} s with the start of Python")


def left() -> None:
    check("no group of a scan", not groups(), groups())
    check("no program in the kernel", not in_kernel(), in_kernel())


if __name__ == "__main__":
    {"groups": groups_}.get(sys.argv[1], globals().get(sys.argv[1]))()
    sys.exit(bool(wrong))
