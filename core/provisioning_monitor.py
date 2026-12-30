# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Provisioning monitor (Phase P1) — the long-running, root decision loop.

Rules (ABSOLUTE SAFETY CONTRACT):
  * While ``provisioning_enabled`` is FALSE → strict NO-OP. The loop takes NO network
    action and does not even probe; it only reads the setting. (The one exception is a
    transition: if an AP we raised is still up when the switch goes off, tear it down.)
  * While enabled → raise the AP only after offline PERSISTS past ``grace_seconds``;
    tear it down only after internet is confirmed STABLE for a short window — so
    flapping connectivity cannot flap the AP (hysteresis).
  * Never raise the AP on an interface that carries the default route or SSH
    (``self_link_reason``), and reserve the AP interface while up. So the uplink is
    never dropped for an AP, whether it leads to the internet or not. The AP only takes
    back an adapter that was its own until it stepped aside, see ``_reason_against``.
    A link beside the uplink gives way only when no other adapter is free.

And, while enabled, never end up with neither internet nor a hotspot:
  * ``ap_active`` is what NetworkManager reports, not what was asked for. An AP that
    dropped or never came back is raised again, without a new grace period.
  * If the Pi is on a second network that has internet, it uses that one, unless
    programs still get through on the first and only the test address does not answer.
  * If the chosen adapter is missing or in use, a free one carries the AP.
  * A radio that serves the AP cannot rejoin the known network once that returns (a
    router that rebooted). So the AP steps aside every few minutes to let it try, and
    comes back when that brought no internet.

Pure-ish and testable: all time comes from ``now_fn`` and all network effects go
through a :class:`NetworkBackend`, so ``step()`` is driven deterministically with a
fake clock and a ``MockBackend`` — no real networking in the suite.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from typing import Callable, Optional

from core import adapters, provisioning as prov
from core import provisioning_iface as iface_mod
from core import provisioning_net as net
from core import provisioning_state as pstate
from core.provisioning_backend import NetworkBackend
from core.provisioning_turns import RETRY_WINDOW_SECONDS, Turns

log = logging.getLogger("sentinel.provisioning.monitor")

RUN_ID = "provisioning"
STABLE_ONLINE_SECONDS = 8.0        # internet must hold this long before AP teardown
RETRY_SAVED_SECONDS = 300.0        # AP up this long -> let a known network come back
RETRY_SAVED_BUSY_SECONDS = 900.0   # ... or this long while somebody is using the AP
RAISE_BACKOFF_MAX = 60.0           # longest pause between two attempts to raise the AP
STUCK = "NetworkManager did not take it down; it is tried again every few seconds"


def ap_fingerprint(settings: dict) -> str:
    """Changes when a running AP no longer matches the settings. A hash, so that the
    password is not kept around."""
    keys = ("ap_ssid", "ap_password", "ap_hidden", "ap_ip", "ap_prefix",
            "friendly_hostname", "ap_ifname", "ap_iface_mac")
    raw = json.dumps([settings.get(k) for k in keys], default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ProvisioningMonitor:
    def __init__(self, backend: NetworkBackend, config, *,
                 settings_fn: Optional[Callable[[], dict]] = None,
                 now_fn: Callable[[], float] = time.monotonic,
                 registry=None,
                 stable_online_seconds: float = STABLE_ONLINE_SECONDS,
                 captive_dns_path: Optional[str] = None,
                 adapters_fn: Callable[[], dict] = iface_mod.wifi_adapters):
        self.backend = backend
        self.config = config
        self._settings_fn = settings_fn or (lambda: prov.load_provisioning(config))
        self._now = now_fn
        self._reg = registry
        self._stable = stable_online_seconds
        self._captive = captive_dns_path
        self._adapters = adapters_fn
        # internal state
        self.ap_active = False
        self._paused = False
        self._started = False
        self._offline_since: Optional[float] = None
        self._online_since: Optional[float] = None
        self._reserved_iface: Optional[str] = None
        self._ap_iface = ""                         # where the AP is (or last was)
        self._ap_print = ""                         # ap_fingerprint() of the running AP
        self._ap_since = 0.0
        # it could not be taken down for certain, by this run or by the last one
        self._stuck = pstate.get_phase(config).get("phase") == "teardown_failed"
        self._raise_due = False                     # no hotspot although there should be
        self._fails = 0
        self._next_raise = 0.0
        self._said = ""                             # why there is none
        self._told: Optional[tuple] = None          # the phase written last
        self._traffic_first: Optional[set] = None   # backend.traffic() on going offline
        # the AP has stepped aside:
        self._lent = ""                             # its adapter until then
        self._traffic_then: set = set()             # backend.traffic() at that moment
        self._turns = Turns(backend, now_fn)        # the known networks there meanwhile
        self._lock = threading.RLock()

    # ── coordination with join/rescan (same process, shared radio) ─────────────
    def pause(self) -> None:
        """Stop the loop from acting on the radio while a join/rescan runs."""
        with self._lock:
            self._paused = True
            self._told = None                       # the job writes phases of its own
            if self.ap_active:
                self._lend()

    def resume(self, changed: bool = True) -> None:
        """``changed``: the job may have changed what the Pi is connected to."""
        with self._lock:
            self._paused = False
            if changed:                        # re-arm the hysteresis timers
                self._offline_since = self._online_since = None
            self._told = None

    def set_ap_active(self, active: bool, reserved_iface: Optional[str] = None) -> None:
        """Let a join/rescan report the post-attempt AP reality back to the monitor."""
        with self._lock:
            self.ap_active = bool(active)
            if reserved_iface is not None:
                self._reserved_iface = reserved_iface

    def live_settings(self) -> dict:
        """The settings with ``ap_ifname`` set to the adapter in question right now: the
        one that carries the AP, else the chosen one under its present name."""
        with self._lock:
            s = self._settings_fn()
            if self.ap_active and self._ap_iface:
                return dict(s, ap_ifname=self._ap_iface)
            return dict(s, ap_ifname=self._chosen(s) or str(s.get("ap_ifname", "")))

    def joined(self) -> None:
        """A join got the Pi online: the AP is gone and its adapter is in use."""
        with self._lock:
            self._ap_gone()
            self._raise_due = False
            self._turns.end()
            self._lent = ""
            self._traffic_first = None
            self._release_iface()

    def restore_ap(self) -> bool:
        """After a failed join or a rescan: make sure the AP is there. When it cannot be
        raised now, the loop keeps trying without waiting for the grace period."""
        with self._lock:
            settings = self._settings_fn()
            if self.ap_active and self.backend.ap_is_up():
                self._ap_since, self._lent = self._now(), ""
                return True
            self._ap_gone()
            up = self._raise_ap(settings, scan=False) == "ap_raised"
            self._raise_due = not up
            self._report(online=False)
            return up

    # ── one decision iteration ─────────────────────────────────────────────────
    def step(self) -> dict:
        """Run one iteration; returns a small snapshot for logging/tests. Never
        raises."""
        with self._lock:
            try:
                return self._step_locked()
            except Exception as e:  # noqa: BLE001 — a monitor must never die
                log.error("monitor step error: %s", e)
                return {"enabled": None, "error": str(e), "ap": self.ap_active}

    def _step_locked(self) -> dict:
        if self._paused:
            return {"enabled": None, "action": "paused", "ap": self.ap_active}
        if not self._started:
            self._started = True
            if self._captive:
                net.remove_dns(self._captive)  # left behind by a power cut during a start
        settings = self._settings_fn()
        if not settings.get("provisioning_enabled"):
            return {"enabled": False, "online": None, "action": self._step_off(),
                    "ap": self.ap_active}

        now = self._now()
        online = self.backend.is_online()
        action = self._step_online(now) if online else self._step_offline(settings, now)
        self._report(online, stuck=action == "teardown_failed")
        return {"enabled": True, "online": online, "ap": self.ap_active,
                "action": action, "offline_for": (now - self._offline_since)
                if self._offline_since else 0}

    def _step_off(self) -> str:
        """Strict no-op: no probe, no network reads at all."""
        action = "noop"
        if self.ap_active or self._stuck:      # transition enabled->disabled: tear down
            action = "disabled_teardown" if self._teardown_ap() else "teardown_failed"
        if action != "teardown_failed":
            self._release_iface()              # held between two attempts
            self._tell("idle", "switched off")
        self._offline_since = self._online_since = self._traffic_first = None
        self._raise_due = False
        self._turns.end()
        self._lent = ""
        self._fails, self._next_raise, self._said = 0, 0.0, ""
        return action

    def _step_online(self, now: float) -> str:
        self._offline_since = None
        self._raise_due = False
        self._turns.end()                      # a known network came back
        self._lent = ""
        self._fails, self._next_raise, self._said = 0, 0.0, ""
        if self._online_since is None:
            self._online_since = now
        if not (self.ap_active or self._stuck):
            self._release_iface()
            return "online_idle"
        if now - self._online_since < self._stable:
            return "online_settling"           # waiting out the stable window
        return "online_teardown" if self._teardown_ap() else "teardown_failed"

    def _step_offline(self, settings: dict, now: float) -> str:
        if self._online_since is not None or self._traffic_first is None:
            self._traffic_first = self.backend.traffic()
        self._online_since = None
        if self._offline_since is None:
            self._offline_since = now
        if self.ap_active:
            return self._hold_ap(settings, now)
        if self._turns.running:
            if self._turns.going_on():
                return "retry_waiting"
            self._raise_due = True
        if not self._raise_due and \
                now - self._offline_since < int(settings.get("grace_seconds", 45)):
            return "offline_grace"             # counting down grace before AP
        self._raise_due = True                 # until it is up, or we are online
        if now < self._next_raise:
            return "raise_backoff"
        if self._use_other_link():
            self._next_raise = now + RAISE_BACKOFF_MAX
            return "other_link"
        return self._raise_ap(settings)

    def _hold_ap(self, settings: dict, now: float) -> str:
        """Offline with the AP up: is it still there, still as configured, and is it
        time to let a known network try?"""
        if not self.backend.ap_is_up():
            self._ap_gone()
            if self.backend.client_link_reason(self._ap_iface):
                # Somebody has put this adapter on a network by hand. That gets its time to
                # connect, and from then on it is a link like any other.
                log.warning("the provisioning AP gave way to a connection on %s", self._ap_iface)
                self._turns.begin(self._ap_iface)
                return "displaced"
            log.warning("the provisioning AP went down by itself; raising it again")
            self._raise_due = True
            action = self._raise_ap(settings)
            return "re_raised" if action == "ap_raised" else action
        if ap_fingerprint(settings) != self._ap_print:
            log.info("the hotspot settings changed; raising the AP again with them")
            self._lend()
            if not self._take_down():
                return "teardown_failed"
            self._raise_due = True
            action = self._raise_ap(settings)
            return "reconfigured" if action == "ap_raised" else action
        up_for = now - self._ap_since
        if up_for < RETRY_SAVED_SECONDS:
            return "offline_ap_up"
        if self.backend.ap_clients(self._ap_iface) > 0 and (
                up_for < RETRY_SAVED_BUSY_SECONDS
                or self.backend.ssh_session_on(self._ap_iface)):
            return "offline_ap_up"              # somebody types a password there, or works
        action = "other_link" if self._use_other_link() else "offline_ap_up"
        known = [] if action == "other_link" else self.backend.known_networks(self._ap_iface)
        if not known:
            self._ap_since = now                # look again after another full turn
            return action
        return self._step_aside(settings, known)

    # ── the AP makes way for a known network ───────────────────────────────────
    def _lend(self) -> None:
        """The AP is about to leave its adapter, for a moment only."""
        self._lent, self._traffic_then = self._ap_iface, self.backend.traffic()

    def _step_aside(self, settings: dict, known: list) -> str:
        self._lend()
        if not self._take_down():
            return "still_up"
        # The adapter stays reserved, so that no scan takes it in the meantime.
        self._tell("retrying", "looking for a known network")
        log.info("AP paused for up to %d s to let a known network come back",
                 RETRY_WINDOW_SECONDS)
        seen = {n["ssid"] for n in self._scan(self._lent, [n["ssid"] for n in known])}
        if self._turns.begin(self._lent, known, seen):
            return "retry_saved"
        self._raise_due = True                  # none of them is here: no need to wait
        action = self._raise_ap(settings, scan=False)
        return "retry_in_vain" if action == "ap_raised" else action

    def _use_other_link(self) -> bool:
        """The default route leads to no internet. If the Pi is on another network that
        has it, use that one: better than a hotspot, which might even take that very
        adapter. True when no hotspot is needed."""
        links = self.backend.links()
        if len(links) < 2:
            return False
        for ifn in links:
            if not self.backend.probe(ifn):
                continue
            if any(self._gets_through(other, self._traffic_first)
                   for other in links if other != ifn):
                # The line in use works after all, and whoever reaches the Pi over it would
                # lose it with another route.
                self._said = "the Pi seems to have internet although the test address " \
                             "does not answer"
                return True
            if self.backend.prefer(ifn) and self.backend.is_online():
                log.warning("no internet over the default route; %s goes first now", ifn)
                return True
        return False

    def _gets_through(self, ifn: str, before: set) -> bool:
        """Does this link have internet, and only the test address does not answer there?
        A connection to the internet that is not in ``before`` shows it, because one from
        back then can be dead without the kernel knowing. It shows nothing where the
        network answers every address itself, with a sign-in page."""
        return bool(self.backend.traffic(ifn) - before) \
            and not self.backend.behind_sign_in_page(ifn)

    # ── AP raise / teardown ────────────────────────────────────────────────────
    def _chosen(self, settings: dict) -> str:
        """Present name of the chosen adapter, "" when it is not plugged in."""
        name = str(settings.get("ap_ifname", "") or "")
        mac = settings.get("ap_iface_mac", "")
        return iface_mod.resolve(name, mac, self._adapters() if mac else {})

    def _raise_ap(self, settings: dict, scan: bool = True) -> str:
        """Raise the AP on the chosen adapter, else on another free one: this is the
        last way to reach a Pi without a screen. When the chosen one is on a network, that
        link only ends if there is no free one. Returns the result for the chosen one, or
        "ap_raised"."""
        chosen = self._chosen(settings)
        linked = chosen and chosen != self._lent and self.backend.client_link_reason(chosen)
        if not chosen:
            result, why = "iface_absent", "the chosen Wi-Fi adapter is not there"
        elif linked:
            result, why = "linked", linked
        else:
            result, why = self._raise_on(chosen, settings, scan)
        if result != "ap_raised":
            for spare in adapters.hotspot_order(self.backend.spare_ap_ifaces()):
                if spare == chosen or (spare != self._lent
                                       and self.backend.client_link_reason(spare)):
                    continue
                if self._raise_on(spare, settings, scan)[0] == "ap_raised":
                    log.warning("the setup hotspot is on %s instead: %s", spare, why)
                    result = "ap_raised"
                    break
        if result == "linked":
            result, why = self._raise_on(chosen, settings, scan)
        if result == "ap_raised":
            self._fails, self._next_raise, self._said = 0, 0.0, ""
            self._raise_due = False
            return result
        self._fails += 1
        self._next_raise = self._now() + min(RAISE_BACKOFF_MAX, 5.0 * 2 ** min(self._fails, 5))
        if why != self._said:                   # once, not on every attempt
            self._said = why
            log.warning("no setup hotspot: %s", why)
        return result

    def _reason_against(self, ifn: str) -> str:
        """Why the AP must not go on this adapter, "" when it may."""
        if ifn != self._lent:                   # never hijack the uplink / SSH iface
            return self.backend.self_link_reason(ifn)
        # The AP was here until it stepped aside. A link that is here now came up since
        # then and brought no internet, so it may make way again, unless it is of use:
        # somebody is logged in over it, or a program did get through to the internet
        # (then it is the probe address that fails, and the tunnel may depend on it).
        if self.backend.ssh_session_on(ifn):
            return f"somebody is logged in over {ifn}"
        if self._gets_through(ifn, self._traffic_then):
            return (f"{ifn} seems to have internet although the test address does not "
                    "answer")
        return ""

    def _raise_on(self, ifn: str, settings: dict, scan: bool) -> tuple:
        """One attempt on one adapter: ``(result, reason)``."""
        wanted = ap_fingerprint(settings)
        settings = dict(settings, ap_ifname=ifn)
        reason = self._reason_against(ifn)
        if reason:
            if self._reserved_iface == ifn:
                self._release_iface()
            return "refused_self_link", reason
        if self._reg is not None:
            if self._reserved_iface not in (None, ifn):
                self._release_iface()
            ok, why = self._reg.claim(ifn, RUN_ID, mode="ap", label="provisioning AP")
            if not ok:
                return "iface_busy", why
            self._reserved_iface = ifn
        # scan + cache BEFORE the AP rises (unconnected radio can scan)
        if scan:
            self._scan(ifn)
        in_the_way = self.backend.client_link(ifn)
        if not self.backend.set_limits(ifn, str(settings.get("ap_ip", "")), True):
            log.warning("other networks can reach the setup page as well: the rule that keeps "
                        "them away could not be set")
        self._ap_iface = ifn
        if self.start_ap(settings):
            self.ap_active, self._lent = True, ""
            self._ap_print = wanted
            self._ap_since = self._now()
            log.info("provisioning AP raised on %s", ifn)
            return "ap_raised", ""
        # ap_up failed -> release the reservation, stay inert (monitor retries)
        self._release_iface()
        if in_the_way:
            self.backend.connect(in_the_way, ifn)
        if ifn == self._lent and self._fails >= 2:
            self._lent = ""                     # the third time: leave it to its link
        return "ap_raise_failed", f"{ifn} did not start the hotspot"

    def start_ap(self, settings: dict) -> bool:
        """Start the AP, with the portal's address as the answer to every name. A join uses
        this as well, to bring the AP back."""
        up = net.start_hotspot(self.backend, settings, self._captive, net.captive_dns_conf(
            settings.get("ap_ip", "10.42.0.1"), settings.get("friendly_hostname", "")))
        if not up:
            # Perhaps only nmcli has stopped waiting. An AP that comes up later knows no names,
            # and its rules must not go before it is down for certain.
            self._take_down()
        return up

    def _scan(self, ifn: str, want=()) -> list:
        try:
            nets = self.backend.scan(ifn, want)
        except Exception as e:  # noqa: BLE001
            log.debug("scan on %s failed: %s", ifn, e)
            return []
        if nets:
            pstate.set_networks(self.config, nets)
        return nets

    def _ap_gone(self) -> None:
        self.ap_active = self._stuck = False
        self.backend.lift_limits()

    def _take_down(self) -> bool:
        """Take the AP off the air. False when it is still there: then it also stays
        ``ap_active`` and reserved, and the next step tries again."""
        try:
            down = self.backend.ap_down()
        except Exception as e:  # noqa: BLE001
            log.error("ap_down raised: %s", e)
            down = False
        if down:
            self._ap_gone()
        else:
            self._stuck = True
            log.error("the provisioning AP did not go down; trying again")
        return down

    def _teardown_ap(self) -> bool:
        if not self._take_down():
            self._tell("teardown_failed", STUCK, self._ap_iface)
            return False
        self._release_iface()
        self._tell("idle", "AP down")
        log.info("provisioning AP torn down")
        return True

    # ── what the portal and Settings are told ──────────────────────────────────
    def _report(self, online: bool, stuck: bool = False) -> None:
        if stuck:
            self._tell("teardown_failed", STUCK, self._ap_iface)
        elif self.ap_active:
            self._tell("ap_up", f"AP on {self._ap_iface}", self._ap_iface)
        elif online:
            self._tell("online", "connected")
        elif self._turns.running:
            self._tell("retrying", "looking for a known network")
        elif self._said:
            self._tell("no_hotspot", self._said)
        else:
            self._tell("idle", "offline; waiting before the hotspot starts")

    def _tell(self, phase: str, detail: str, iface: str = "") -> None:
        """Record the phase when it changes, and once at the start, because the file may
        still tell of the time before a power cut."""
        if (phase, detail, iface) == self._told:
            return
        if self._told is not None or phase != "idle" \
                or pstate.get_phase(self.config).get("phase") != "idle":
            pstate.set_phase(self.config, phase, detail, iface)
        self._told = (phase, detail, iface)

    def _release_iface(self) -> None:
        if self._reg is not None and self._reserved_iface is not None:
            try:
                self._reg.release(self._reserved_iface, RUN_ID)
            except Exception:  # noqa: BLE001
                pass
        self._reserved_iface = None

    # ── blocking loop (used by the systemd service) ────────────────────────────
    def run(self, stop_event: threading.Event, poll_interval: float = 5.0) -> None:
        log.info("provisioning monitor loop started")
        try:
            while not stop_event.is_set():
                self.step()
                stop_event.wait(poll_interval)
        finally:
            # cleanup on ANY exit: leave the interface usable
            try:
                if self.ap_active or self._stuck:
                    self._teardown_ap() or self._teardown_ap()
                else:
                    self._release_iface()
            except Exception as e:  # noqa: BLE001
                log.error("monitor cleanup error: %s", e)
            log.info("provisioning monitor loop stopped")
