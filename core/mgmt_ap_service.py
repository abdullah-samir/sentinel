# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Root MANAGEMENT-AP supervisor (Phase P2) — the privileged half.

Runs as root (systemd ``sentinel-mgmt-ap.service``). It is the ONLY thing that
touches the network for this feature: a tiny decision loop that, while enabled,
keeps a WPA2 hotspot up on the configured **dedicated USB NIC** so the dashboard is
reachable from a phone. Unlike P1's provisioning monitor it does not wait for the Pi to
be offline: the hotspot comes up with or without internet. But the Pi's own network goes
first, when it needs the same NIC (see below).

ABSOLUTE SAFETY CONTRACT (why this is zero-risk):
  * While ``mgmt_ap_enabled`` is FALSE → strict NO-OP: no network action, and NO
    interface reservation is held. The one exception is the enabled→disabled
    transition: an AP we raised is torn down and its reservation released.
  * The AP rises ONLY on the configured NIC, and only after the same guarantees as
    :func:`core.state.interface_safety_check`: it is refused if that NIC is the live
    default-route / SSH interface (self-lockout), carries the Pi's own Wi-Fi link even
    without a route yet (an attempt that brings no address ends after some minutes), or
    is busy (held by another run). There is NEVER a fallback to any other interface — if
    the NIC is absent, unsafe, or reserved, the AP simply does not come up.
  * The AP does not keep the Pi offline. While the Pi is on no network, a NIC that a saved
    network depends on is left to that one first (:meth:`MgmtApSupervisor._kept_free`), and
    an AP that is already up makes way for it from time to time (``_make_way``). Away from
    home the AP comes up all the same. The owner's saved networks are read and started,
    never changed.
  * The NIC is found by its permanent MAC, so a reboot that shuffles the ``wlanN`` names
    cannot move the AP to another adapter. Settings that hold a bare name still work;
    for those ``wlan0`` stays refused.
  * On 5 GHz, when the owner has chosen that, it is only on a channel without radar on which
    the adapter and the rules of the country let it send, asked anew before every start. When
    it does not come up there it goes back to 2.4 GHz and says so: it may be the only way in.
  * The NIC is reserved in ``mode="ap"`` for the AP's lifetime and released on
    teardown / process exit, so the interfaces panel attributes it correctly and no
    scan can fight it.

Pure-ish and testable: all network effects go through a :class:`NetworkBackend`, so
``step()`` is driven deterministically with a ``MockBackend`` + a fake registry — no
real networking in the suite. The real nmcli path (:class:`MgmtApBackend`) runs only
on the Pi, never in the test suite or this build.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from core import adapters, bands
from core import mgmt_ap as cfgmod
from core import provisioning_iface as iface_mod
from core import provisioning_net as net
from core.mgmt_ap import MGMT_AP_CON_NAME, MGMT_DNS_PATH, profile_settings
from core.provisioning_monitor import RUN_ID as SETUP_RUN_ID, STUCK
from core.provisioning_turns import Turns

log = logging.getLogger("sentinel.mgmt_ap.service")

RUN_ID = "mgmt-ap"
AP_LABEL = "management AP"
RAISE_BACKOFF_MAX = 60.0        # longest pause between two failed attempts to raise it
# A saved network gets this long to come by itself, after power-on and after the link was
# lost: NetworkManager pauses for 5 minutes after some failures, a router needs its time after
# a power cut. An AP in its way looks for it again at this interval.
WAIT_SECONDS = 360.0
# As long as NetworkManager's four attempts at a network that gives no address. With two of
# those in range it would never stop trying, so then the AP takes the adapter back.
JOIN_SECONDS = 240.0
# After a start on 5 GHz that failed, or an AP that was gone again within the first minute, the
# next starts are on 2.4 GHz for so long.
SHORT_LIFE = 60.0
WITHOUT_5 = 3600.0
NOT_CLOSED = ("other networks can reach the dashboard through its address: the rule that "
              "prevents this could not be set")
NOT_LIMITED = ("its devices can use the Pi's internet link and reach the network behind it, "
               "and " + NOT_CLOSED)


class MgmtApBackend(net.NmcliBackend):
    """Reuses P1's :class:`NmcliBackend` plumbing but targets the DISTINCT management
    con-name and a table of its own, so the two APs never collide."""

    CON_NAME = MGMT_AP_CON_NAME
    NFT_TABLE = "sentinel_mgmt_ap"


def _present_interfaces() -> set:
    """Interfaces currently present per /sys/class/net; empty set on failure."""
    try:
        return {d.name for d in Path("/sys/class/net").iterdir()}
    except OSError:
        return set()


# ── the supervisor ──────────────────────────────────────────────────────────────
class MgmtApSupervisor:
    def __init__(self, backend, config, *,
                 settings_fn: Optional[Callable[[], dict]] = None,
                 registry=None,
                 present_fn: Callable[[], set] = _present_interfaces,
                 adapters_fn: Callable[[], dict] = iface_mod.wifi_adapters,
                 channel_fn: Callable[[str], int] = adapters.hotspot_channel,
                 dns_path: Optional[str] = None,
                 con_name: str = MGMT_AP_CON_NAME,
                 now_fn: Callable[[], float] = time.monotonic):
        self.backend = backend
        self.config = config
        self._settings_fn = settings_fn or (lambda: cfgmod.load_mgmt_ap(config))
        self._reg = registry
        self._present = present_fn
        self._adapters = adapters_fn
        self._channel_5 = channel_fn
        self._dns = dns_path
        self.con_name = con_name
        self._now = now_fn
        # internal state
        self.ap_active = False
        self._reserved_iface: Optional[str] = None
        self._ap_iface = ""                     # where the AP is (or last was)
        self._ap_print = ""                     # what the running AP was raised with
        self._limited = False                   # our nft table is in place: the AP is up, or
                                                # a start that failed may still bring it up
        self._not_limited = ""                  # it should be, but could not be set
        self._next_limit = 0.0
        self._channel = 0                       # the running AP's one on 5 GHz, 0 on 2.4
        self._raised = 0.0                      # when it came up
        self._no_5 = ("", 0.0)                  # 5 GHz failed with these settings: until when
        self._not_on_5 = ""                     # why the AP is on 2.4 GHz although 5 is chosen
        self._fails = 0
        self._next_raise = 0.0
        self._tried_print = ""                  # what the last attempt was made with
        # the Pi's own network, when it depends on the same adapter:
        self._uplink = ""                       # the adapter with the default route now
        self._linked = 0.0                      # when there was one last. 0: at power-on
        self._linked_by = ""                    # ... and which one
        self._aired = 0.0                       # when the AP was on the air last
        self._looked = float("-inf")            # the last look for a saved network ...
        self._tried = float("-inf")             # ... and the last one by the adapter itself
        self._in_vain = 0                       # turns since then that brought no link
        self._turns = Turns(backend, now_fn)    # a saved network is having its turn
        self._names = ""                        # which ones only this adapter can join, ...
        self._offline = ""                      # ... and what is said of it while the AP is up
        # Last status written, at first the one an earlier run has left: after a power
        # cut that may still say "up".
        self._said = (cfgmod.get_status(config).get("state", "off"),)
        if self._said[0] == "teardown_failed":  # that run ended, but its hotspot may still be up
            self._limited = True
        self._lock = threading.RLock()

    # ── one decision iteration ─────────────────────────────────────────────────
    def step(self) -> dict:
        with self._lock:
            try:
                return self._step_locked()
            except Exception as e:  # noqa: BLE001 — a supervisor must never die
                log.error("mgmt-ap step error: %s", e)
                return {"enabled": None, "error": str(e), "ap": self.ap_active}

    def _step_locked(self) -> dict:
        settings = self._settings_fn()
        enabled = bool(settings.get("mgmt_ap_enabled"))

        if not enabled:
            action = "noop"
            if self.ap_active or self._limited:     # transition enabled->disabled: tear down
                action = "disabled_teardown" if self._teardown_ap() else "teardown_failed"
            elif self._said[0] != "off":
                self._say("off", "switched off")
            # strict no-op: hold no reservation, take no network action
            if not self.ap_active:
                self._turns.end()
                self._release_iface()          # held while the AP made way
            self._fails, self._next_raise = 0, 0.0
            return {"enabled": False, "ap": self.ap_active, "action": action}

        ifn = self._iface(settings)
        wanted = self._fingerprint(settings, ifn)
        changed = self.ap_active and wanted != self._ap_print
        was_on = self._ap_iface if self.ap_active else ""
        # any edit while up (password, name, address, NIC, sharing) or a NIC that was
        # unplugged: drop the old AP, so that a replaced password stops working now
        if changed and not self._teardown_ap():
            return {"enabled": True, "ap": self.ap_active, "action": "teardown_failed",
                    "iface": ifn}

        self._uplink = self.backend.uplink()
        if self._uplink:
            self._linked, self._in_vain, self._offline = self._now(), 0, ""
            self._linked_by = self._uplink
        if self._uplink or self._turns.ifname != ifn:
            self._turns.end()
        self._turns.going_on()                 # starts the next network when one has failed

        if self.ap_active and self.backend.ap_is_up(self.con_name) and not self._make_way(ifn):
            action, self._aired = "holding", self._now()
            if self._not_limited and self._now() >= self._next_limit:
                self._limit(settings, ifn)
            self._say_up(ifn)
        else:
            dropped = self.ap_active           # the AP went down underneath us
            self.ap_active = False
            if dropped and self._channel and self._now() - self._raised < SHORT_LIFE:
                self._no_5 = (wanted, self._now() + WITHOUT_5)
            if wanted == self._tried_print and self._now() < self._next_raise:
                action = "raise_backoff"
            else:
                self._tried_print = wanted
                action, why = self._raise_ap(settings, ifn, again=was_on == ifn)
                if action == "ap_raised":
                    if self._aired < self._looked:      # back from a look: the pause starts now
                        self._looked = self._tried = self._now()
                    self._aired = self._raised = self._now()
                    self._say_up(ifn)
                    self._ap_print = wanted
                    action = "re_raised" if dropped else \
                        "reconfigured" if changed else action
                else:
                    self._say("down", why)
        return {"enabled": True, "ap": self.ap_active, "action": action, "iface": ifn}

    def _iface(self, settings: dict) -> str:
        """Present name of the chosen NIC, "" when none is chosen or it is not there."""
        name = str(settings.get("mgmt_ap_ifname", "") or "").strip()
        mac = settings.get("mgmt_ap_iface_mac", "")
        return iface_mod.resolve(name, mac, self._adapters() if mac else {})

    @staticmethod
    def _fingerprint(settings: dict, ifn: str) -> str:
        """Changes when a running AP no longer matches the settings (a hash, so that the
        password is not kept around)."""
        raw = json.dumps([profile_settings(settings), ifn, settings.get("mgmt_ap_hostname"),
                          settings.get("mgmt_ap_band"), bool(settings.get("share_internet"))],
                         sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _say_up(self, ifn: str) -> None:
        self._say("up", f"on {ifn}" + (f", {bands.words(self._channel)}" if self._channel
                                       else ""), ifn)

    def _say(self, state: str, detail: str, iface: str = "") -> None:
        """Log and record what is going on, once per change and not every 5 seconds.
        ``iface``: where the AP is on the air, "" when it is not."""
        warning = "; ".join(filter(None, (self._not_limited, self._offline, self._not_on_5))) \
            if iface else ""
        said = (state, detail, warning, iface)
        if said == self._said:
            return
        self._said = said
        bad = warning or state not in ("up", "off")
        (log.warning if bad else log.info)("management AP %s: %s", state,
                                           "; ".join(filter(None, said[1:3])))
        cfgmod.set_status(self.config, *said)

    # ── the Pi's own network comes first ───────────────────────────────────────
    def _needed(self, known: list, elsewhere: Callable[[dict], bool]) -> list:
        """Those of the saved networks that need the hotspot's adapter. One that is not tied
        to it does not, when another adapter can join it (``elsewhere``)."""
        needed = [n for n in known if n.get("bound") or not elsewhere(n)]
        self._names = " or ".join(n["ssid"] for n in needed[:2])
        self._offline = "" if not needed else (
            f"the Pi is on no network, and this adapter looks for the saved network {self._names} "
            "only from time to time, while no device is connected to the hotspot")
        return needed

    def _free_adapters(self, ifn: str) -> list:
        """The other Wi-Fi adapters that nobody is using."""
        return [a for a in self.backend.idle_wifi() if a != ifn
                and not (self._reg is not None and self._reg.busy_reason(a, RUN_ID))]

    def _setup_iface(self, ifn: str) -> str:
        """The other adapter that the setup hotspot has, "" without one. It makes way for the
        saved networks by itself, so those that are not tied to this one can come there."""
        held = self._reg.reservations() if self._reg is not None else {}
        return next((a for a, r in held.items() if a != ifn and r["alive"]
                     and r.get("run_id") == SETUP_RUN_ID), "")

    def _hear(self, adapters: list, known: list) -> set:
        """The names on the air there."""
        wanted = [n["ssid"] for n in known]
        return {n["ssid"] for a in adapters for n in self.backend.scan(a, wanted)}

    def _begin_turn(self, ifn: str, known: list, heard: set) -> bool:
        begun = self._turns.begin(ifn, known, heard)
        if begun and heard:
            self._in_vain += 1                  # until there is a link
        return begun

    def _client_link(self, ifn: str) -> str:
        """Why the adapter belongs to a link of the Pi's own, up or coming up. One that has
        no address after all that time does not count any more."""
        if self._now() - max(self._linked, self._aired, self._looked) >= JOIN_SECONDS \
                and self.backend.client_link(ifn) and ifn not in self.backend.links():
            return ""
        return self.backend.client_link_reason(ifn)

    def _looking(self, ifn: str) -> str:
        return f"{ifn} is looking for the saved network {self._names} first"

    def _kept_free(self, ifn: str, again: bool) -> str:
        """Why the adapter is left alone although nobody is using it: the Pi is on no
        network, and a saved one needs this adapter and may still come. "" when the AP may
        have it. ``again``: the AP was there until a moment ago, and only comes back."""
        if self._turns.running:
            return self._looking(ifn)
        if again or self._uplink:
            return ""
        known, others = self.backend.known_networks(ifn), self._free_adapters(ifn)
        if known is None:
            return f"NetworkManager does not say which saved networks need {ifn}"
        known = self._needed(known, lambda n: bool(others or self._setup_iface(ifn)))
        now = self._now()
        if not known:
            return ""
        if now - self._linked < WAIT_SECONDS:
            return (f"{ifn} is left free for a few minutes, because only this adapter can join "
                    f"the saved network {self._names}")
        if now - self._looked < WAIT_SECONDS:
            return ""                           # it is not here, or did not let the Pi in
        taken = self._reserve(ifn)
        if taken:
            return taken
        self._looked = self._tried = now
        return self._looking(ifn) if self._begin_turn(ifn, known, self._hear([ifn], known)) else ""

    def _make_way(self, ifn: str) -> bool:
        """The AP is up and the Pi is on no network. True when the AP has just left its
        adapter, because a saved network depends on it: either another adapter hears that
        one, or nobody is connected to the AP, so that this adapter can have a look itself."""
        now = self._now()
        if self._uplink or now - max(self._linked, self._looked) < WAIT_SECONDS:
            return False
        self._looked = now
        known, others = self.backend.known_networks(ifn) or [], self._free_adapters(ifn)
        heard = self._hear(others if known else [], known)
        known = self._needed(known, lambda n: n["ssid"] in heard)
        if not known or self.backend.ssh_session_on(ifn):
            return False
        here = any(n["ssid"] in heard for n in known)
        busy, times = self.backend.ap_clients(ifn) > 0, 1
        if busy and not here:
            return False                        # nobody is thrown off for a look
        if busy:                                # nor every time by one that keeps the Pi out
            times = 2 ** min(self._in_vain, 4)
        elif others and not here:               # they may not receive every band
            times = 3
        elif (setup := self._setup_iface(ifn)) and not any(n.get("bound") for n in known):
            # Nor may that one, unless it had the link last. Then this one hardly ever looks:
            # if the network came here, there would be no AP at home.
            times = 16 if setup == self._linked_by else 3
        if now - max(self._linked, self._tried) < times * WAIT_SECONDS or not self._take_down():
            return False
        self._tried = now
        self._say("down", self._looking(ifn))
        self._begin_turn(ifn, known, heard if here else self._hear([ifn], known))
        return True

    # ── AP raise / teardown ────────────────────────────────────────────────────
    def _raise_ap(self, settings: dict, ifn: str, again: bool) -> tuple:
        """Gate (same guarantees as interface_safety_check) then raise: ``(result,
        reason)``. NO fallback: any refusal leaves the AP down and nothing reserved, except
        for the moment in which it makes way."""
        pinned = bool(iface_mod.norm_mac(settings.get("mgmt_ap_iface_mac")))
        reason = ""
        if not ifn:
            result, reason = ("iface_absent", "the chosen Wi-Fi adapter is not plugged in") \
                if pinned else ("no_iface", "no Wi-Fi adapter is chosen")
        elif ifn == "wlan0" and not pinned:     # a bare name; it is usually the uplink
            result, reason = "refused_wlan0", ("wlan0 is known by name only; choose the "
                                               "adapter again in Settings")
        elif ifn not in self._present():
            result, reason = "iface_absent", f"{ifn} is not there"
        else:
            # self-lockout guard (fail-closed in the backend): never the uplink / SSH iface
            result, reason = "refused_self_link", self.backend.self_link_reason(ifn)
            if not reason:
                result, reason = "refused_client_link", self._client_link(ifn)
            if not reason:
                result, reason = "kept_free", self._kept_free(ifn, again)
        if reason:
            if self._limited:                   # a running AP has dropped, or see below
                self._take_down()
            if not self._turns.running:         # else no scan may take it meanwhile
                self._release_iface()
            return result, reason
        taken = self._reserve(ifn)
        if taken:
            return "iface_busy", taken
        # before the AP: there must be no moment in which it is open to others, or passes a
        # client on to the uplink
        self._limit(settings, ifn)
        self._ap_iface = ifn
        if self._start(settings, ifn):
            self.ap_active = True
            self._fails, self._next_raise = 0, 0.0
            return "ap_raised", ""
        # ap_up failed -> release the reservation, stay inert (loop retries later). Perhaps
        # only nmcli has stopped waiting, so the rules stay until the AP is down for certain.
        self._take_down()
        self._release_iface()
        self._fails += 1
        self._next_raise = self._now() + min(RAISE_BACKOFF_MAX, 5.0 * 2 ** min(self._fails, 5))
        return "ap_raise_failed", f"{ifn} did not start the hotspot"

    def _start(self, settings: dict, ifn: str) -> bool:
        """On 5 GHz when that is chosen and possible, else on 2.4 GHz. That one is tried at once
        after a start on 5 GHz that failed: nobody is to be without a way in because of that."""
        self._channel, self._not_on_5 = 0, ""
        if settings.get("mgmt_ap_band") == "5":
            wanted = self._fingerprint(settings, ifn)
            failed = self._no_5[0] == wanted and self._now() < self._no_5[1]
            channel = 0 if failed else self._channel_5(ifn)
            if channel and self._start_on(settings, ifn, channel):
                self._channel = channel
                return True
            if channel and not self._down():
                return False                    # half of it may still be there
            self._not_on_5 = "it is on 2.4 GHz and not on 5, because " + (
                f"{ifn} did not start it there" if failed or channel else
                f"{ifn} may not open a hotspot there now")
            if not self._start_on(settings, ifn, 0):
                return False                    # so 5 GHz was not the reason
            if channel:
                self._no_5 = (wanted, self._now() + WITHOUT_5)
            return True
        return self._start_on(settings, ifn, 0)

    def _start_on(self, settings: dict, ifn: str, channel: int) -> bool:
        return net.start_hotspot(
            self.backend, profile_settings(dict(settings, mgmt_ap_ifname=ifn), channel),
            self._dns, cfgmod.mgmt_dns_conf(settings.get("mgmt_ap_ip"),
                                            settings.get("mgmt_ap_hostname")))

    def _limit(self, settings: dict, ifn: str) -> None:
        """Close the hotspot off (``set_limits``). When that fails it comes up all the same,
        because it may be the owner's only way in, but Settings says so, and it is tried
        again every minute."""
        share = bool(settings.get("share_internet"))
        self._limited, self._not_limited = True, ""
        if not self.backend.set_limits(ifn, str(settings.get("mgmt_ap_ip", "")), share):
            self._not_limited = NOT_CLOSED if share else NOT_LIMITED
            self._next_limit = self._now() + 60.0

    def _lift_limits(self) -> None:
        self._not_limited = ""
        if self._limited:
            self._limited = False
            self.backend.lift_limits()

    def _down(self) -> bool:
        try:
            return self.backend.ap_down()
        except Exception as e:  # noqa: BLE001
            log.error("ap_down raised: %s", e)
            return False

    def _take_down(self) -> bool:
        """Take the AP off the air, and its rules after that. False when it is still there:
        then it also stays ``ap_active`` and reserved, and a later step tries again."""
        down = self._down()
        if down:
            self.ap_active = False
            self._lift_limits()
        else:
            log.error("the management AP did not go down; trying again")
        return down

    def _teardown_ap(self) -> bool:
        if not self._take_down():
            self._say("teardown_failed", STUCK, self._ap_iface)
            return False
        self._ap_print = ""
        self._release_iface()
        self._say("off", "taken down")
        return True

    def _reserve(self, ifn: str) -> str:
        """Atomic reservation in "ap" mode (idempotent if we already hold it). Returns who has
        the adapter instead, "" when it is ours."""
        if self._reg is None:
            return ""
        if self._reserved_iface not in (None, ifn):
            self._release_iface()
        ok, why = self._reg.claim(ifn, RUN_ID, mode="ap", label=AP_LABEL)
        if ok:
            self._reserved_iface = ifn
        return "" if ok else why

    def _release_iface(self) -> None:
        if self._reg is not None and self._reserved_iface is not None:
            try:
                self._reg.release(self._reserved_iface, RUN_ID)
            except Exception:  # noqa: BLE001
                pass
        self._reserved_iface = None

    # ── blocking loop (used by the systemd service) ────────────────────────────
    def run(self, stop_event: threading.Event, poll_interval: float = 5.0) -> None:
        log.info("management-AP supervisor loop started")
        try:
            while not stop_event.is_set():
                self.step()
                stop_event.wait(poll_interval)
        finally:
            # cleanup on ANY exit: leave the interface usable
            try:
                if self.ap_active or self._limited:
                    self._teardown_ap() or self._teardown_ap()
                else:
                    self._release_iface()
            except Exception as e:  # noqa: BLE001
                log.error("mgmt-ap cleanup error: %s", e)
            log.info("management-AP supervisor loop stopped")


# ── systemd entrypoint ──────────────────────────────────────────────────────────
def main(argv=None) -> int:
    """systemd ExecStart. Fail-safe: ships disabled (strict no-op until the master
    switch is turned on in the dashboard), and on ANY exit the loop's cleanup leaves
    the interface usable and removes the DNS snippet."""
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    from core.config import Config
    from core.provisioning_ipc import stop_on_signal
    from core.state import get_interface_registry
    config = Config.from_env()
    backend = MgmtApBackend(lambda: cfgmod.load_mgmt_ap(config), config)
    sup = MgmtApSupervisor(backend, config,
                           registry=get_interface_registry(config),
                           dns_path=MGMT_DNS_PATH)
    stop = threading.Event()
    stop_on_signal(stop.set)
    try:
        sup.run(stop)
        return 0
    finally:
        try:
            net.remove_dns(MGMT_DNS_PATH)
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    raise SystemExit(main())
