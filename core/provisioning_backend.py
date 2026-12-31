# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Provisioning network-backend abstraction (Phase P1).

The monitor and the join state machine are written against this ABC so they are
unit-tested with ``MockBackend`` (records calls, scriptable outcomes) and NEVER touch
the real Pi during the build. The real implementation (``NmcliBackend`` in
:mod:`core.provisioning_net`) is the only place that runs nmcli, and it is exercised
solely in the separate supervised live test.

Every method is written to be fail-safe: the caller (monitor/join) guarantees the
invariant "never AP + client up together, always AP-fallback"; the backend just
performs one primitive action and reports success/failure without raising.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class JoinResult:
    rc: int                       # 0 == nmcli connect succeeded (associated)
    reason: str = ""              # human reason on failure
    profile: str = ""             # the NM profile name nmcli used/created
    why: str = ""                 # what went wrong: password | gone | address, "" when unclear


class NetworkBackend(ABC):
    """One primitive network action per method; never raises. The orchestrators
    enforce the single-radio / AP-fallback invariants on top of these."""

    @abstractmethod
    def nm_connectivity_full(self) -> bool:
        """NetworkManager's own connectivity == 'full' (interface-agnostic)."""

    @abstractmethod
    def probe(self, ifname: str = "") -> bool:
        """True iff the configured connectivity probe URL succeeds (real internet). With
        ``ifname`` it is asked through that adapter, whatever the default route is."""

    def is_online(self) -> bool:
        """Genuinely online = NM says full AND the probe passes."""
        return self.nm_connectivity_full() and self.probe()

    def behind_sign_in_page(self, ifname: str = "") -> bool:
        """True iff the network answers the probe itself, as hotel and campus networks do
        that want a person to sign in first. False when nothing answers (no internet at
        all) and when it cannot be told."""
        return False

    @abstractmethod
    def self_link_reason(self, ifname: str) -> str:
        """Non-empty reason to REFUSE using ``ifname`` (it carries the default route
        or SSH); '' when safe. The AP must never rise on such an interface."""

    def uplink(self) -> str:
        """The adapter with the default route, "" while the Pi is on no network."""
        return ""

    def ssh_session_on(self, ifname: str) -> bool:
        """Is somebody logged in over SSH through ``ifname``? True when unsure."""
        return True

    def traffic(self, ifname: str = "") -> set:
        """The connections programs on the Pi have open to the internet right now, with
        ``ifname`` only those over that adapter, in any form that can be compared with an
        earlier answer. Empty when unsure."""
        return set()

    def client_link(self, ifname: str) -> str:
        """The UUID of the network link of the Pi's own that ``ifname`` has or is getting,
        "" when there is none."""
        return ""

    def client_link_reason(self, ifname: str) -> str:
        """Non-empty while NetworkManager uses ``ifname`` for a Wi-Fi link of its own
        (also while that is still connecting, when there is no route to see yet)."""
        return ""

    def links(self) -> list:
        """The adapters, Wi-Fi and cable, over which the Pi is on some network now."""
        return []

    def idle_wifi(self) -> list:
        """The Wi-Fi adapters NetworkManager could join a network with right now."""
        return []

    def prefer(self, ifname: str) -> bool:
        """Send the Pi's own traffic through ``ifname`` first. Drops no link, and is
        forgotten when that adapter connects anew."""
        return False

    def spare_ap_ifaces(self) -> list:
        """Names of the Wi-Fi adapters that could carry a hotspot, best first."""
        return []

    def known_networks(self, ifname: str) -> Optional[list]:
        """``[{"uuid", "ssid", "hidden", "bound"}]``: the saved Wi-Fi networks NetworkManager
        would join on ``ifname`` by itself, its favourite first. Not those that another
        adapter is on already. ``bound``: the profile names this adapter, so no other one
        can take it. None when NetworkManager does not say."""
        return []

    def connect(self, uuid: str, ifname: str) -> bool:
        """Start joining a saved network and do not wait for the outcome. True when
        NetworkManager accepted it. This also lifts its block on a profile that was
        disconnected before."""
        return False

    # ── choosing the Wi-Fi by hand (core.wifi_choice) ──────────────────────────
    def wifi_devices(self) -> Optional[list]:
        """``[{"ifname", "state", "uuid", "name"}]`` of the Wi-Fi adapters, with
        NetworkManager's word for the state and the connection each has or is getting, also a
        hotspot. None when NetworkManager does not say."""
        return []

    def saved_wifi(self, ifname: str) -> Optional[list]:
        """``[{"uuid", "ssid", "hidden", "key"}]``: every saved Wi-Fi network that ``ifname``
        may join, the one used last first. ``key``: its kind of key, "" for an open network.
        None when NetworkManager does not say."""
        return []

    def profiles(self) -> Optional[set]:
        """The UUIDs of all saved connections; None when NetworkManager does not say."""
        return set()

    def forget(self, uuid: str) -> bool:
        """Delete one saved connection. Callers delete ONLY what they have just created."""
        return False

    def heard(self, ifname: str) -> list:
        """As :meth:`scan`, but only what is known already. Never scans."""
        return []

    def activate(self, uuid: str, ifname: str, timeout: int) -> JoinResult:
        """Join a saved network and wait until it is up, link and address."""
        return JoinResult(rc=1, reason="not supported")

    def leave(self, ifname: str) -> bool:
        """End the connection of this adapter, and keep it free until somebody connects it
        again. What is saved stays saved."""
        return False

    def has_address(self, ifname: str) -> bool:
        """Has the adapter an address that other devices can reach? True when unsure."""
        return True

    def ap_clients(self, ifname: str) -> int:
        """How many devices are connected to the hotspot on ``ifname``. 0 when there is no way
        to tell, but 1 when there was no answer in time: nobody is thrown off for that."""
        return 0

    @abstractmethod
    def scan(self, ifname: str, want=()) -> list:
        """Rescan + return parsed nearby networks (strongest-first, de-duped). ``want``:
        names that are hoped for, worth a second look when none of them is heard."""

    @abstractmethod
    def ap_up(self, settings: dict) -> bool:
        """Create/activate the dedicated AP profile on settings['ap_ifname']. A client
        link on that adapter gives way to it, and stays free to come back later."""

    @abstractmethod
    def ap_down(self) -> bool:
        """Deactivate the dedicated AP profile. Disturbs nothing else. True only when
        the hotspot is really off the air."""

    def ap_is_up(self, con_name: str = "") -> bool:
        """Best-effort: is the dedicated AP profile currently ACTIVE? Both supervisors
        use it to notice an AP that dropped and re-raise it. Concrete (not abstract)
        with a safe default of True so a backend that cannot check never triggers a
        needless re-raise."""
        return True

    def dns_ready(self, name: str, ip: str) -> bool:
        """Wait, a few seconds at most, until the hotspot's own name server answers
        ``name`` with ``ip``: from then on it has read what it was to know."""
        return True

    def set_limits(self, ifname: str, ap_ip: str, share: bool) -> bool:
        """Close the hotspot's address to everybody but the clients on ``ifname`` and the Pi
        itself. Unless ``share``, those clients reach the Pi and nothing behind it. Replaces
        the limits set before."""
        return True

    def lift_limits(self) -> bool:
        """Undo :meth:`set_limits`."""
        return True

    @abstractmethod
    def profile_exists(self, name: str) -> bool:
        """True iff an NM connection profile with this name already exists, or when that
        cannot be told: then nobody may take it for one of ours."""

    @abstractmethod
    def join(self, ssid: str, password: str, ifname: str, timeout: int,
             hidden: bool = False) -> JoinResult:
        """`nmcli --wait <timeout> dev wifi connect <ssid> password <pass> ifname ..`
        with SSID/password passed as ARGUMENTS (never a shell string). Always makes a
        profile of its own (``JoinResult.profile``), so that a mistyped password cannot
        replace the one in a saved profile. ``hidden``: the network does not announce
        its name, so it has to be asked for."""

    @abstractmethod
    def delete_profile(self, name: str) -> bool:
        """Delete a connection PROFILE by name. Callers delete ONLY a profile they
        just created — never a pre-existing one."""


# ── mock backend for tests ──────────────────────────────────────────────────────
@dataclass
class MockBackend(NetworkBackend):
    """Scriptable, records every call in ``.calls``. Defaults model a healthy radio.

    Scripting:
      - ``online`` / ``full`` / ``probe_ok`` : connectivity booleans (online overrides).
      - ``online_sequence`` : pop one bool per is_online() call (for flapping tests).
      - ``join_results`` : queue of JoinResult returned by successive join() calls.
      - ``existing_profiles`` : names profile_exists() reports True for.
      - ``self_link`` : map ifname -> refusal reason.
      - ``scan_networks`` : what scan() returns.
      - ``ap_up_ok`` / ``ap_down_ok`` : force those to fail.
      - ``ap_up_bad`` : interfaces on which ap_up fails.
      - ``client_links`` : map ifname -> UUID of the network it is on.
      - ``online_via`` : adapters whose own network has internet although the default
        route leads nowhere: the probe succeeds through them, or once one is preferred.
      - ``open_connections`` : map ifname -> set of connections to the internet.
      - ``sign_in_page`` / ``ssh_on`` / ``spare`` / ``known`` / ``clients`` / ``route`` /
        ``idle`` : the answers of the other optional questions.
      - ``wifi`` : the Wi-Fi adapters, None for a NetworkManager that is silent. Their state
        follows from ``client_links`` and from the AP on ``ap_on``.
      - ``saved`` : what saved_wifi() returns; activate() gives the next of
        ``activate_results`` (default: it works) and then puts the adapter on that network.
    """
    full: bool = True
    probe_ok: bool = True
    online: bool = None  # type: ignore
    online_sequence: list = field(default_factory=list)
    join_results: list = field(default_factory=list)
    existing_profiles: set = field(default_factory=set)
    self_link: dict = field(default_factory=dict)
    scan_networks: list = field(default_factory=list)
    ap_up_ok: bool = True
    ap_down_ok: bool = True
    calls: list = field(default_factory=list)
    ap_active: bool = False
    ap_up_bad: set = field(default_factory=set)
    sign_in_page: bool = False
    ssh_on: set = field(default_factory=set)
    open_connections: dict = field(default_factory=dict)
    client_links: dict = field(default_factory=dict)
    online_via: set = field(default_factory=set)
    preferred: str = ""
    spare: list = field(default_factory=list)
    known: list = field(default_factory=list)
    clients: int = 0
    route: str = ""
    idle: list = field(default_factory=list)
    wifi: Optional[list] = field(default_factory=lambda: ["wlan0"])
    saved: list = field(default_factory=list)
    activate_results: list = field(default_factory=list)
    address: bool = True
    ap_on: str = ""

    def _log(self, name, *args):
        self.calls.append((name, *args))

    def nm_connectivity_full(self) -> bool:
        self._log("nm_connectivity_full")
        return self.full

    def probe(self, ifname: str = "") -> bool:
        self._log("probe", *([ifname] if ifname else []))
        ok = self.probe_ok if self.online is None else bool(self.online)
        return ok or (ifname or self.preferred) in self.online_via

    def is_online(self) -> bool:
        self._log("is_online")
        if self.online_sequence:
            return bool(self.online_sequence.pop(0))
        if self.online is not None:
            return bool(self.online) or self.preferred in self.online_via
        return self.full and self.probe_ok

    def self_link_reason(self, ifname: str) -> str:
        self._log("self_link_reason", ifname)
        return self.self_link.get(ifname, "")

    def behind_sign_in_page(self, ifname: str = "") -> bool:
        return self.sign_in_page

    def ssh_session_on(self, ifname: str) -> bool:
        return ifname in self.ssh_on

    def traffic(self, ifname: str = "") -> set:
        return {(i, c) for i, cs in self.open_connections.items() for c in cs
                if ifname in ("", i)}

    def client_link(self, ifname: str) -> str:
        return self.client_links.get(ifname, "")

    def client_link_reason(self, ifname: str) -> str:
        return f"{ifname} is in use" if self.client_links.get(ifname) else ""

    def links(self) -> list:
        return list(self.client_links)

    def uplink(self) -> str:
        return self.route

    def idle_wifi(self) -> list:
        return list(self.idle)

    def prefer(self, ifname: str) -> bool:
        self._log("prefer", ifname)
        self.preferred = ifname
        return True

    def spare_ap_ifaces(self) -> list:
        return list(self.spare)

    def known_networks(self, ifname: str) -> list:
        return list(self.known)

    def connect(self, uuid: str, ifname: str) -> bool:
        self._log("connect", uuid, ifname)
        return True

    def wifi_devices(self) -> Optional[list]:
        if self.wifi is None:
            return None
        return [{"ifname": i, "uuid": self.client_links.get(i, ""),
                 "name": "sentinel-ap" if self.ap_active and i == self.ap_on else "",
                 "state": "connected" if self.client_links.get(i)
                 or self.ap_active and i == self.ap_on else "disconnected"} for i in self.wifi]

    def saved_wifi(self, ifname: str) -> Optional[list]:
        return None if self.wifi is None else [dict(n) for n in self.saved]

    def profiles(self) -> Optional[set]:
        return None if self.wifi is None else {n["uuid"] for n in self.saved}

    def forget(self, uuid: str) -> bool:
        self._log("forget", uuid)
        self.saved = [n for n in self.saved if n["uuid"] != uuid]
        self.client_links = {i: u for i, u in self.client_links.items() if u != uuid}
        return True

    def heard(self, ifname: str) -> list:
        return list(self.scan_networks)

    def activate(self, uuid: str, ifname: str, timeout: int) -> JoinResult:
        self._log("activate", uuid, ifname, timeout)
        res = self.activate_results.pop(0) if self.activate_results else JoinResult(rc=0)
        if res.rc == 0:
            self.client_links[ifname] = uuid
        return res

    def leave(self, ifname: str) -> bool:
        self._log("leave", ifname)
        self.client_links.pop(ifname, None)
        return True

    def has_address(self, ifname: str) -> bool:
        return self.address

    def ap_clients(self, ifname: str) -> int:
        return self.clients

    def set_limits(self, ifname: str, ap_ip: str, share: bool) -> bool:
        self._log("set_limits", ifname, ap_ip, share)
        return True

    def lift_limits(self) -> bool:
        self._log("lift_limits")
        return True

    def scan(self, ifname: str, want=()) -> list:
        self._log("scan", ifname)
        return list(self.scan_networks)

    def ap_up(self, settings: dict) -> bool:
        self._log("ap_up", settings.get("ap_ifname"))
        ok = self.ap_up_ok and settings.get("ap_ifname") not in self.ap_up_bad
        if ok:
            self.ap_active, self.ap_on = True, settings.get("ap_ifname")
        return ok

    def ap_down(self) -> bool:
        self._log("ap_down")
        if self.ap_down_ok:
            self.ap_active = False
        return self.ap_down_ok

    def ap_is_up(self, con_name: str = "") -> bool:
        self._log("ap_is_up", con_name)
        return self.ap_active

    def profile_exists(self, name: str) -> bool:
        self._log("profile_exists", name)
        return name in self.existing_profiles

    def join(self, ssid: str, password: str, ifname: str, timeout: int,
             hidden: bool = False) -> JoinResult:
        # record WITHOUT the password
        self._log("join", ssid, ifname, timeout, *(["hidden"] if hidden else []))
        if self.join_results:
            return self.join_results.pop(0)
        return JoinResult(rc=0, profile=ssid)

    def delete_profile(self, name: str) -> bool:
        self._log("delete_profile", name)
        self.existing_profiles.discard(name)
        return True

    # helpers for assertions
    def names(self) -> list:
        return [c[0] for c in self.calls]
