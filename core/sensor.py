# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the passive sensors (Zeek, Suricata, Kismet, tshark) have in common.

Kept in one place:

  * :func:`run_engine` — start the engine, wait until it is really listening, let it
    observe for the requested time, stop it with SIGINT so it flushes its logs, and
    say honestly how that went (:class:`EngineRun`). A crashed engine must never read
    as a quiet network.
  * :func:`record_coverage` — keep with the run how that sensor did.
  * :func:`client_port` — is this port the client's end of a conversation rather than
    a service?

No capture logic here: the engine listens, and nothing is ever transmitted.
"""
from __future__ import annotations

import logging
import re
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence

log = logging.getLogger("sentinel.sensor")

OUTPUT_FILE = "engine.out"          # the engine's stdout + stderr, in its log dir
_POLL_SECONDS = 0.2
_TAIL_BYTES = 65536

# Linux hands out client ports from here up (Windows and macOS from 49152).
EPHEMERAL_FLOOR = 32768
_CLIENT_ONLY = frozenset({(68, "udp"), (546, "udp")})     # DHCP / DHCPv6 client


def client_port(port: int, proto: str = "tcp", peer_port: Optional[int] = None) -> bool:
    """True when ``port`` is most likely the client's end of a flow: in the ephemeral
    range, a DHCP client port, or talking to a well-known port on the other side."""
    if port >= EPHEMERAL_FLOOR or (port, proto) in _CLIENT_ONLY:
        return True
    return peer_port is not None and 0 < peer_port < 1024 <= port


def record_coverage(store, sensor: str, **record) -> None:
    """Save with the run how one passive sensor did: ``stats["passive_sensors"][sensor]``,
    where ``ok`` means that it worked and heard something. (``stats["sensors"]`` is taken:
    the number of RF sensors seen, which replaces anything else when the run is saved.)"""
    store.annotate("passive_sensors",
                   {**(store.annotation("passive_sensors") or {}), sensor: record})


@dataclass
class EngineRun:
    """How one engine run went. ``seconds`` is the time it was actually listening (the
    whole run for a pcap), so start-up time is never sold as coverage."""

    returncode: Optional[int] = None
    seconds: float = 0.0
    startup_seconds: float = 0.0
    ready: bool = False              # it reported that it is listening
    ended_early: bool = False        # a live engine quit before it was told to
    timed_out: bool = False          # it should have ended by itself, and did not in time
    stopped: bool = False            # the run was stopped
    error: str = ""                  # it could not be started at all
    output: str = ""                 # the last lines it printed

    @property
    def failure(self) -> str:
        """Why the result cannot be trusted ('' = the engine did its job)."""
        if self.error:
            return f"it could not be started: {self.error}"
        if self.timed_out:
            return "it did not finish in time"
        if self.ended_early:
            code = self.returncode
            how = (f"was killed by signal {-code}" if code is not None and code < 0
                   else f"stopped on its own (exit code {code})")
            return f"it {how} after {self.startup_seconds + self.seconds:.0f} s"
        return ""

    def describe(self) -> str:
        """``failure`` plus the engine's own last words."""
        said = " | ".join(ln.strip() for ln in self.output.splitlines() if ln.strip())
        return self.failure + (f". It said: {said[-400:]}" if self.failure and said else "")


def _tail(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - _TAIL_BYTES))
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def run_engine(args: Sequence[str], cwd, *, seconds: float, live: bool,
               ready: str = "", ready_limit: float = 120.0, grace: float = 12.0,
               ready_logs: Sequence[str] = (),
               should_stop: Optional[Callable[[], bool]] = None) -> EngineRun:
    """Run ``args`` in ``cwd`` and return how it went. Never raises.

    Live: the clock starts when the engine prints ``ready`` (a regex, looked for in its
    output and in ``ready_logs``); without a marker, or after ``ready_limit`` seconds
    without one, it starts right away. Then it observes for ``seconds`` and gets SIGINT.
    With ``live=False`` it is expected to end by itself (it reads a file, or has a limit of
    its own): it gets ``seconds`` plus the same start-up allowance."""
    cwd = Path(cwd)
    result = EngineRun()
    out = cwd / OUTPUT_FILE
    begun = time.monotonic()
    try:
        with out.open("wb") as fh:           # a file: a pipe nobody drains would block it
            proc = subprocess.Popen(list(args), cwd=str(cwd), stdin=subprocess.DEVNULL,
                                    stdout=fh, stderr=subprocess.STDOUT)
    except (OSError, ValueError) as e:
        result.error = str(e)
        return result

    def stop_requested() -> bool:
        try:
            return bool(should_stop and should_stop())
        except Exception:  # noqa: BLE001
            return False

    def wait_until(deadline: float, done: Callable[[], bool] = lambda: False) -> None:
        while proc.poll() is None and time.monotonic() < deadline and not done():
            if stop_requested():
                result.stopped = True
                return
            time.sleep(min(_POLL_SECONDS, max(0.01, deadline - time.monotonic())))

    try:
        if live:
            if ready:
                marker = re.compile(ready, re.IGNORECASE)
                logs = [out, *(cwd / name for name in ready_logs)]
                wait_until(begun + ready_limit,
                           lambda: any(marker.search(_tail(p)) for p in logs))
                result.ready = any(marker.search(_tail(p)) for p in logs)
            listening = time.monotonic()
            result.startup_seconds = listening - begun
            if not result.stopped:
                wait_until(listening + seconds)
            result.seconds = time.monotonic() - listening
            result.ended_early = proc.poll() is not None
        else:
            wait_until(begun + seconds + (ready_limit if ready else 30.0))
            result.seconds = time.monotonic() - begun
            result.timed_out = proc.poll() is None and not result.stopped
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)          # clean stop: it flushes its logs
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                log.warning("sensor engine ignored SIGINT for %.0f s; killing it", grace)
    except Exception as e:  # noqa: BLE001 — judging a run must not crash the caller
        result.error = result.error or str(e)
    finally:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        result.returncode = proc.returncode
        result.output = "\n".join(_tail(out).splitlines()[-6:])
    if not live and result.returncode not in (0, None) and not (result.timed_out
                                                               or result.stopped):
        result.ended_early = True
    return result
