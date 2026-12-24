# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the panel can change about the Pi itself: refresh the data that scans rely on, restart
the dashboard, restart the Pi or switch it off. Each call blocks, so the panel makes it from a
worker thread.

The last three need a permission that the panel's user does not have by itself:
deploy/polkit/50-sentinel-panel.rules. Without it the system refuses, and this says so. The same
goes for the restart of the network, which has a rule of its own.
"""
from __future__ import annotations

import logging
import re
import subprocess
import sys
import tempfile
import time

from core import updates
from display.actions import Answer
from display.facts import DASHBOARD_UNIT
from display.facts_pi import FEEDS

log = logging.getLogger("sentinel.panel.actions")

UPDATE_WAIT_S = 6 * 3600                        # then the panel stops waiting for its end
RESTART_WAIT_S = 90
NETWORK_WAIT_S = 900                            # systemd ends it before that (500 + 2 x 180 s)
READ_S = 5.0                                    # to read what comes before the screen goes dark
RULES = "deploy/polkit/ 50-sentinel-panel.rules"        # the space: a place to break the line
NETWORK_RULES = "deploy/polkit/ 52-sentinel-panel- network.rules"
NETWORK_UNIT = "sentinel-network-restart.service"
ANSWERS_SOON = "The dashboard answers again in a few seconds."


# --------------------------------------------------------------------------- #
# the data that scans rely on
# --------------------------------------------------------------------------- #
def not_updated(said: str) -> list:
    """The names of the data that the command line reports as not refreshed."""
    return [FEEDS[key][0] for key in updates.not_refreshed(said)]


def update(config, *, wait_s: float = UPDATE_WAIT_S) -> Answer:
    """Refresh everything with the project's own command line and wait for its end. It is a
    session of its own, like a scan: it goes on when the panel is restarted. It never works
    beside a scan: the command looks for one before each part."""
    argv = [sys.executable, "-m", "core.cli", "feeds", "--update"]
    try:
        with tempfile.TemporaryFile() as out:
            child = subprocess.Popen(argv, cwd=str(config.root), stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            log.info("data update started from the panel")
            try:
                code = child.wait(timeout=wait_s)
            except subprocess.TimeoutExpired:
                log.warning("the data update started from the panel is still running")
                return Answer(False, ("It is still running after six hours. Something may be "
                                      "wrong with it.",))
            out.seek(0)
            said = out.read().decode("utf-8", "replace")
    except OSError as e:
        log.error("the data update could not be started: %s", type(e).__name__)
        return Answer(False, (f"It could not be started ({type(e).__name__}).",))
    failed = not_updated(said)
    log.log(logging.INFO if code == 0 else logging.WARNING,
            "the data update started from the panel ended with code %d%s", code,
            f"; not refreshed: {', '.join(failed)}" if failed else "")
    return _updated(code, failed)


def _updated(code: int, failed: list) -> Answer:
    return Answer(*updates.data_outcome(code, failed, len(failed) == len(FEEDS)))


# --------------------------------------------------------------------------- #
# restart, switch off
# --------------------------------------------------------------------------- #
def _command(argv: list, what: str, timeout: float, rules: str = RULES) -> Answer:
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        log.error("%s: no answer after %d s", what, timeout)
        return Answer(False, ("The system did not answer in time.",))
    except OSError as e:
        log.error("%s: %s", what, type(e).__name__)
        return Answer(False, (f"The system could not be asked ({type(e).__name__}).",))
    if done.returncode == 0:
        log.info("%s from the panel", what)
        return Answer(True)
    said = " ".join(done.stderr.split())
    log.error("%s was refused: %s", what, said[:300])
    if "inhibit" in said:
        return Answer(False, ("Another program keeps the Pi on just now, perhaps an update of "
                              "the system.", "Try again in a few minutes."))
    if re.search(r"authentication|denied|not permitted", said, re.IGNORECASE):
        return Answer(False, ("The system does not allow the panel to do this.",
                              f"How to allow it: {rules}"))
    return Answer(False, ("The system reported an error. The panel's log has it.",))


def restart_dashboard() -> Answer:
    done = _command(["systemctl", "--no-ask-password", "restart", DASHBOARD_UNIT],
                    "restart of the dashboard", RESTART_WAIT_S)
    return Answer(True, (ANSWERS_SOON,)) if done.ok else done


def restart_network() -> Answer:
    """Start the root part and wait for its end. What it does is fixed there; it is told
    nothing. How it went is in its own record (display/facts_net.py)."""
    return _command(["systemctl", "--no-ask-password", "start", NETWORK_UNIT],
                    "restart of the network", NETWORK_WAIT_S, NETWORK_RULES)


def power(what: str, *, read_s: float = READ_S) -> Answer:
    """``what``: "restart" or "off". logind is asked for exactly that, without a password
    prompt and without overruling a program that needs the Pi to stay on."""
    call = {"restart": "Reboot", "off": "PowerOff"}[what]
    time.sleep(read_s)
    return _command(["busctl", "--allow-interactive-authorization=no", "call",
                     "org.freedesktop.login1", "/org/freedesktop/login1",
                     "org.freedesktop.login1.Manager", call, "b", "false"],
                    {"restart": "restart of the Pi", "off": "shutdown of the Pi"}[what], 30)
