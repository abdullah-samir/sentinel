# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Everything the panel can change, in one place: the two hotspot switches, the start of a
scan and the end of the one that is running (display/actions_pi.py has what concerns the Pi
itself). Nothing in the rest of the package writes
a setting or starts a program that changes something.

A switch goes through the checks of the dashboard's two routes (/settings/provisioning
and /settings/mgmt_ap in dashboard/app.py): the same discovery, the same save functions,
and only the switch in the update. This module never writes those files itself, so it
cannot get around a check. It takes seconds, so the panel calls it from a worker thread.

A hotspot's password is read here and nowhere else in the package, only for the join
code. It is never put into a text, a log line or an exception.
"""
from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Tuple

from core import listening, mgmt_ap, provisioning, provisioning_net
from core.readiness import active_run, ask_to_stop
from core.radio import NAMES as FEATURES
from core.state import default_route_iface
from dashboard import provisioning_discovery as discovery
from display.gfx import NBSP, fit
from display.model import ABSENT, Hotspot, Model, Outcome, Plan, Request, Step
from display.words import NO_ADAPTER, NO_PASSWORD, UNPLUGGED, first_clause, plain, wait

log = logging.getLogger("sentinel.panel.actions")

READONLY_SETTING = "SENTINEL_PANEL_READONLY"
READONLY_WORDS = "This panel is set to read-only. It shows everything and changes nothing."
WHERE = "Where to fix it: dashboard, Settings."

SCAN_WAIT_S = 48 * 3600                         # then the panel stops waiting for its end
# The steps that listen for a set time: the variable that sets it for one scan, and the value
# in the engine's configuration that it ends up in.
LISTENERS = {"blue.capture_tshark": ("SENTINEL_CAPTURE_SECONDS", "capture_seconds"),
             "blue.passive_intel": ("SENTINEL_PASSIVE_DURATION",
                                    "passive_intel_duration_seconds"),
             "blue.ids_monitor": ("SENTINEL_IDS_DURATION", "ids_duration_seconds"),
             "blue.kismet_monitor": ("SENTINEL_KISMET_DURATION", "kismet_duration_seconds"),
             "red.wifi_scan": ("SENTINEL_WIFI_SCAN_SECONDS", "wifi_scan_seconds"),
             "blue.esp_sensor": ("SENTINEL_ESP_LISTEN_SECONDS", "esp_listen_seconds")}
ALL_PORTS = "65535"
# What a sweep of thousands of ports means for microcontrollers, by the engine's words for it.
SMALL_DEVICES = {
    "priority and IoT ports only": "Small devices are only asked for their usual ports: a long "
                                   "sweep can knock them off the Wi-Fi.",
    "full range": "Every port is tried on small devices too: that can knock them off the Wi-Fi."}
EXIT_REFUSED, EXIT_BUSY = 2, 3                  # core.cli: not started; another scan runs
NOT_STARTED = "Not started. The panel's log says why."


def readonly_from_env() -> bool:
    """True for anything but an empty value or a plain no: a typing mistake must not
    unlock the switches."""
    value = os.environ.get(READONLY_SETTING, "").strip().lower()
    return value not in ("", "0", "false", "no", "off")


# --------------------------------------------------------------------------- #
# the question before a switch moves
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Question:
    """What the dialog says. ``blocked``: it cannot be done, the text says why. ``warning``:
    what the user must not miss; it is shown first."""
    which: str                                  # "provisioning" or "mgmt"
    turn_on: bool
    text: Tuple[str, ...]
    blocked: bool = False
    warning: str = ""


NAMES = {"provisioning": "Provisioning", "mgmt": "Hotspot"}
UNITS = {"provisioning": discovery.PROV_UNIT, "mgmt": discovery.MGMT_UNIT}
# The states of provisioning_discovery in which a hotspot is certainly not on the air. For
# every other one but UP (its service does not run, does not answer, ...) nobody knows.
SILENT = ("NO HOTSPOT", "ON, BUT NOT INSTALLED")


def _short(name: str) -> str:
    """A network's name for the middle of a sentence: at most one line of it."""
    return fit(" ".join(name.split()) or "without a name", 100, "text", 10)


def _service_gap(m: Model, which: str) -> str:
    """Why switching on would have no effect, "" when the service runs."""
    if not m.units:
        return "It will be saved, but it is not known whether its service runs."
    unit = m.units.get(UNITS[which], {})
    if not unit.get("installed"):
        return "It will be saved, but nothing happens until its service is installed."
    return "" if unit.get("active") else \
        "It will be saved, but nothing happens until its service runs."


def _last_way_in(m: Model, which: str) -> bool:
    """Is this hotspot the only way to reach the Pi without a cable?"""
    other = m.hotspot("mgmt" if which == "provisioning" else "provisioning")
    return not m.online and not other.up


def question(which: str, m: Model) -> Question:
    """What will happen when the switch moves from where it is, computed from the facts."""
    h = m.hotspot(which)
    turn_on = not h.on
    if m.readonly:
        return Question(which, turn_on, (READONLY_WORDS,), blocked=True)
    if h.on is None:
        return Question(which, True, ("The settings have not been read yet. Try again in a "
                                      "moment.",), blocked=True)
    if not turn_on:
        return Question(which, False, _off_text(which, h), warning=(
            "No other network: to get back in you need this panel or a cable."
            if _last_way_in(m, which) else ""))
    missing = NO_PASSWORD if not h.password_set else NO_ADAPTER if not h.adapter else \
        UNPLUGGED if h.adapter_note == ABSENT else ""
    if missing:                                 # the checks would refuse it
        return Question(which, True, (missing, WHERE), blocked=True)
    text = _on_text(which, h, m)
    lent = m.radio.brief.get("lent")
    if h.adapter_note and lent and not _service_gap(m, which):      # it comes back by itself
        return Question(which, True, (), warning=(          # no room for more
            f"The USB adapter is lent to {FEATURES.get(str(lent), 'a radio feature')} now. It gives "
            "it back for the hotspot, which can take half a minute."))
    if h.adapter_note:                          # in monitor mode: something listens with it
        return Question(which, True, text[:1], warning=(
            f"{h.adapter} is {h.adapter_note} now, so this may be refused."))
    return Question(which, True, text)


def _off_text(which: str, h: Hotspot) -> Tuple[str, ...]:
    if h.up:
        lost = "Phones on it lose access."
        if h.clients is not None:
            lost = ("Nobody is connected to it." if h.clients == 0 else
                    f"1{NBSP}device loses access." if h.clients == 1 else
                    f"{h.clients}{NBSP}devices lose access.")
        return (f"Stops the hotspot. {lost}",)
    if h.label == "HOTSPOT PAUSED":             # for a moment, to try a network it knows
        return ("The hotspot is paused for a moment. It will not come back.",)
    never = "The Pi will no longer open a hotspot when it has no network."
    if which == "provisioning" and h.label in ("READY", *SILENT):
        return (never,)
    if h.label in SILENT:
        return ("The hotspot is not on the air now, and will stay off.",)
    return ("It is not known whether the hotspot is up. If it is, phones on it lose access.",)


def _on_text(which: str, h: Hotspot, m: Model) -> Tuple[str, ...]:
    gap = _service_gap(m, which)
    if gap:
        return (gap,)
    name = _short(h.ssid)
    if which == "provisioning":
        # Its service asks the internet, not the routing table: a router without internet
        # is "offline" to it as well.
        text = [f"If the internet cannot be reached for {wait(h.grace).replace(' ', NBSP)}, the "
                f"Pi opens the hotspot {name}." if m.online else
                f"The Pi has no network. In about {wait(h.grace).replace(' ', NBSP)} it opens "
                f"the hotspot {name}."]
    else:
        text = [f"The hotspot {name} opens on {h.adapter} in a few seconds."]
        if h.share:
            text.append("Phones on it can use the Pi's internet.")
    return tuple(text)


# --------------------------------------------------------------------------- #
# the switches
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Answer:
    """How a change went. ``lines``: why it was refused and where to put that right, or what
    to keep in mind. In plain words, ready for the screen."""
    ok: bool
    lines: Tuple[str, ...] = ()


def switch(config, which: str, turn_on: bool, *, readonly: bool = False) -> Answer:
    """Move one of the two master switches. Blocks for as long as the checks take."""
    if readonly:
        return Answer(False, (READONLY_WORDS,))
    try:
        ok, errors, warnings = {"provisioning": _switch_provisioning,
                                "mgmt": _switch_mgmt}[which](config, bool(turn_on))
        errors, warnings = (_without_secret(config, which, lines) for lines in (errors, warnings))
    except Exception as e:  # noqa: BLE001 - the panel says so and goes on
        # only the kind of error: its text could quote a setting
        log.error("switching %s %s failed: %s", which, "on" if turn_on else "off",
                  type(e).__name__)
        return Answer(False, (f"The change failed ({type(e).__name__}). The page shows what is "
                              "saved.",))
    log.info("%s switched %s from the panel: %s", which, "on" if turn_on else "off",
             "saved" if ok else f"refused, {len(errors)} reason(s)")
    if not ok:
        disk = any(line.startswith("could not write") for line in errors)   # nothing to set
        return Answer(False, (*_in_words(errors), *(() if disk else (WHERE,))))
    # Like the dashboard: a warning about a hotspot that has just been switched off is
    # nothing anybody can act on.
    return Answer(True, _in_words(warnings) if turn_on else ())


def _in_words(lines) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(plain(line) for line in lines))      # each thing once


def _switch_provisioning(config, turn_on: bool) -> tuple:
    iface_info, shared = discovery.settings_discovery(
        config, exclude_names=[provisioning_net.AP_CON_NAME])
    ok, errors, warnings, _ = provisioning.save_provisioning(
        config, {"provisioning_enabled": turn_on}, iface_info=(iface_info or None),
        shared_subnets=shared)
    return ok, errors, warnings


def _switch_mgmt(config, turn_on: bool) -> tuple:
    iface_info, shared = discovery.settings_discovery(
        config, exclude_names=[mgmt_ap.MGMT_AP_CON_NAME])
    other = provisioning.load_provisioning(config)
    other_subnet = mgmt_ap.mgmt_ap_subnet({"mgmt_ap_ip": other.get("ap_ip", ""),
                                           "mgmt_ap_prefix": other.get("ap_prefix", 24)})
    if other_subnet:                            # the two hotspots must never collide
        shared = list(shared) + [other_subnet]
    ok, errors, warnings, _ = mgmt_ap.save_mgmt_ap(
        config, {"mgmt_ap_enabled": turn_on}, iface_info=(iface_info or None),
        shared_subnets=shared, uplink_iface=default_route_iface() or "")
    return ok, errors, warnings


def _password(config, which: str) -> str:
    if which == "provisioning":
        return str(provisioning.load_provisioning(config).get("ap_password") or "")
    return str(mgmt_ap.load_mgmt_ap(config).get("mgmt_ap_password") or "")


def _without_secret(config, which: str, lines) -> Tuple[str, ...]:
    """The checks do not quote the password. Should one ever do, it stops here."""
    secret = _password(config, which)
    return tuple(str(line).replace(secret, "***") if secret else str(line) for line in lines)


# --------------------------------------------------------------------------- #
# the join code
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class JoinCode:
    """A QR code that joins a phone to a hotspot, as rows of dark (True) modules. It holds
    the password in coded form, so it lives only while it is on the screen."""
    ssid: str
    rows: Tuple[Tuple[bool, ...], ...]

    def __repr__(self) -> str:                  # what a log or a traceback would show
        return f"JoinCode({len(self.rows)} modules)"


class NoCode(Exception):
    """Why there is no join code, in lines for the screen."""


def join_code(config, which: str) -> JoinCode:
    """Raises :class:`NoCode`, for one when the hotspot is off or has no password: a code
    would lead nowhere."""
    if which == "provisioning":
        s, names = provisioning.load_provisioning(config), ("provisioning_enabled", "ap_ssid",
                                                            "ap_hidden")
    else:
        s, names = mgmt_ap.load_mgmt_ap(config), ("mgmt_ap_enabled", "mgmt_ap_ssid",
                                                  "mgmt_ap_hidden")
    on, ssid, hidden = (s.get(name) for name in names)
    secret = _password(config, which)
    if not on or not secret or not ssid:
        raise NoCode("It needs a hotspot that is on and has a password.", WHERE)
    try:
        import segno.helpers                    # here: the rest of the panel works without it
        code = segno.helpers.make_wifi(ssid=ssid, password=secret, security="WPA",
                                       hidden=bool(hidden))
        return JoinCode(str(ssid), tuple(tuple(bool(v) for v in row) for row in code.matrix))
    except ImportError:
        log.error("no join code: the library segno is not installed")
        why = "The library that draws it (segno) is not installed."
    except Exception as e:  # noqa: BLE001 - its text could quote the password
        log.error("the join code for %s failed: %s", which, type(e).__name__)
        why = f"It could not be made ({type(e).__name__})."
    raise NoCode(why, "Choose the network on the phone and type its password.")


# --------------------------------------------------------------------------- #
# a scan
# --------------------------------------------------------------------------- #
def command(request: Request) -> Tuple[list, dict]:
    """``sentinel run`` for this request: its arguments, and the variables that go with it.
    For the scan these win over deploy/sentinel.env and what the dashboard has saved."""
    ports = ALL_PORTS if request.ports == "all" else request.ports
    argv = [sys.executable, "-m", "core.cli", "run", request.workflow]
    argv += [f"--{name}={value}" for name, value in (
        ("target", request.target), ("profile", request.depth), ("timing", request.speed),
        ("top-ports", ports)) if value]
    argv += ["--pn"] if request.no_ping else []
    return argv, {name: str(request.listen) for name, _ in LISTENERS.values()} \
        if request.listen else {}


def plan(config, request: Request) -> Plan:
    """What the scan would do, worked out by the engine itself. Changes nothing.

    The configuration is put together as ``sentinel run`` does it for :func:`command`: what
    the environment says, else what the dashboard has saved, then the options."""
    from core import registry               # here: this brings the whole engine along
    from core.cli import _default_target
    from core.goals import workflow_plan
    from core.readiness import readiness_probe
    from dashboard import launcher, settings
    registry.discover()
    own = replace(config)
    settings.apply_to(own, SimpleNamespace(readonly=False))
    if request.ports:
        own.nmap_top_ports = int(ALL_PORTS if request.ports == "all" else request.ports)
    if request.speed:
        own.nmap_timing = request.speed
    if request.no_ping:
        own.nmap_pn = True
    if request.listen:
        for _, name in LISTENERS.values():
            setattr(own, name, request.listen)

    target, problem = request.target, ""
    try:
        if not target and launcher.needs_target(own, request.workflow):
            target = _default_target(own)
        problem = _refusal(own, target)
    except ValueError as e:                 # advice for a shell is left out, as in scan()
        problem = first_clause(str(e)) or "it cannot be started"
    options = {"profile": request.depth}
    made = workflow_plan(own, request.workflow, profile=request.depth, target=target,
                         readiness=readiness_probe(own))
    if not made.steps:
        problem = "this kind of scan is not there any more"
    ready = [step.module for step in made.steps if step.available]
    guess = launcher.global_estimate(own, request.workflow, options, target)
    said = _recon(own, request, target, made)
    ports = re.match(r"all|(?:top[ -])(\d+)", str(said.get("ports") or ""))
    notes = [SMALL_DEVICES.get(str(said.get("small_devices") or ""), "")]
    if " instead of " in str(said.get("ports")):
        notes.append(f"At this speed only the {ports[1]} most common ports are checked." if ports
                     else "At this speed not all of the ports are checked.")
    return Plan(request, tuple(
        Step(launcher._module_title(step.module), "" if step.available else "skipped",
             reason=reason(step.reason)) for step in made.steps),
        guess["category"], tuple(note for note in notes if note), problem,
        ports=(ports[1] or "all") if ports else "", speed=str(said.get("timing") or ""),
        listen=sum(_seconds(own, name) for name in ready if name in LISTENERS))


def _seconds(config, module: str) -> int:
    """How long this step listens. The Wi-Fi steps work it out when nobody has said it."""
    if module in (listening.WIFI_SCAN, listening.KISMET):
        return listening.seconds(config, module)
    return getattr(config, LISTENERS[module][1])


def reason(said) -> str:
    """Why a step does not run, without the command that would install what it needs."""
    return first_clause(re.split(r" \((?:apt|pip) install| — run `", str(said or ""))[0])


def _refusal(config, target: str) -> str:
    """Why the engine would not start with this target, by its own checks; "" when it would."""
    from core.orchestrator import launch_scope, validate_target
    from core.scope import unread_limit
    return first_clause(unread_limit(config.scope) or
                        launch_scope(validate_target(target), list(config.scope)).error)


def _recon(config, request: Request, target: str, made) -> dict:
    """How devices would be scanned: the ports, the pace, and what becomes of small ones.
    Empty when the scan only listens."""
    from core.enrichment import PROFILE_PRESETS
    from dashboard import launcher
    from plugins.red.recon_nmap import effective_recon
    modules = {step.module for step in made.steps}
    scans = "red.recon_nmap" in modules
    follows = (target or config.scope) and modules & set(launcher._HEARS_SERVICES) and \
        "passive_feed" in PROFILE_PRESETS[made.profile].categories
    if not scans and not follows:
        return {}
    # What is only heard is scanned in small groups, whatever the size of the network.
    return effective_recon(launcher.config_from_options(
        config, {"profile": made.profile}, target=target, workflow=request.workflow),
        target if scans else "")


def scan(config, request: Request, *, wait_s: float = SCAN_WAIT_S) -> Outcome:
    """Run a scan with the project's own command line and wait for its end.

    ``request.target`` is the network that the panel named when it was asked for the scan.
    Without one the command line looks for it itself, or says why it cannot; a workflow that
    only listens then has none.

    ``sentinel run`` applies the scope and safety rules and takes the one run slot, as it
    does for everybody else. The scan is a session of its own: it goes on when the panel is
    stopped or restarted, and the panel never stops it. What the scan found, and why it may
    have ended early, is in its record; this only says what the record cannot."""
    argv, settings = command(request)
    what = request.workflow
    try:
        with tempfile.TemporaryFile() as errors:
            child = subprocess.Popen(argv, cwd=str(config.root), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=errors,
                                     env={**os.environ, **settings}, start_new_session=True)
            log.info("scan %s started from the panel", what)
            try:
                code = child.wait(timeout=wait_s)
            except subprocess.TimeoutExpired:
                log.warning("the scan %s started from the panel is still running", what)
                return Outcome(False, "It is still running after two days. Something may be "
                                      "wrong with it.")
            errors.seek(0, os.SEEK_END)
            errors.seek(max(0, errors.tell() - 4096))
            said = _last_word(errors.read().decode("utf-8", "replace"))
    except OSError as e:
        log.error("the scan %s could not be started: %s", what, type(e).__name__)
        return Outcome(False, f"The scan could not be started ({type(e).__name__}).")
    if code == 0:
        log.info("the scan %s started from the panel has ended", what)
        return Outcome(True, "Finished.")
    log.warning("the scan %s started from the panel ended with code %d: %s", what, code, said)
    if code == EXIT_BUSY and said.startswith("another scan"):
        return Outcome(False, "Another scan was running, so none was started.")
    if code in (EXIT_BUSY, EXIT_REFUSED):       # a dead scan's nmap, or an update of the tools
        why = first_clause(said)
        return Outcome(False, f"Not started: {why}." if why else NOT_STARTED)
    if code in (-signal.SIGKILL, 128 + signal.SIGKILL):
        return Outcome(False, "The system ended the scan, probably because memory ran out.")
    if code < 0 or code in (128 + signal.SIGHUP, 128 + signal.SIGINT, 128 + signal.SIGTERM):
        return Outcome(False, "The scan was stopped.")
    return Outcome(False, f"The scan failed (code {code}). The panel's log says why.")


def stop_scan(config, started_at: str) -> bool:
    """Ask the scan that began at ``started_at`` to end, whoever started it. False when it
    could not be asked, or when it is not the one that is running now: the user has agreed to
    the end of that scan and no other. It ends as after the dashboard's Stop button: what it
    has found by then is kept."""
    now = active_run(config)
    if now is None or str(now["started_at"]) != started_at:
        return False
    asked = ask_to_stop(config) is not None
    log.info("the running scan was %s from the panel", "asked to stop" if asked else
             "to be stopped, but could not be asked,")
    return asked


def _last_word(said: str) -> str:
    """The command line's own reason: its last "error: ..." line, else the last line."""
    lines = [line.strip() for line in said.splitlines() if line.strip()]
    named = [line[6:].strip() for line in lines if line.lower().startswith("error:")]
    return (named or lines or ["no reason given"])[-1][:300]
