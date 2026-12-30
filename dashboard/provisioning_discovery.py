# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Read-only discovery for the provisioning SETTINGS form (Phase P1).

The dashboard uses this to populate the interface dropdown and to validate a save
(interface exists + AP-capable; AP subnet vs existing shared subnets). Everything
here is READ-ONLY nmcli — no rescan, no connection/config changes — and every call
is wrapped so a failure degrades to a safe empty result rather than blocking a save
or raising. The privileged mutating actions live in the root service, never here.

It also answers what the switches on that page cannot: whether anything on this Pi acts
on them (``service_status``).
"""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

from core import adapters as adapters_mod
from core import mgmt_ap as mgmt_mod
from core import provisioning as prov_mod
from core import provisioning_iface as iface_mod
from core import provisioning_ipc as ipc
from core import provisioning_net as prov_net
from core import provisioning_state as pstate

log = logging.getLogger("sentinel.provisioning.discovery")


def _nmcli(args: list[str], timeout: float = 5.0) -> list[str]:
    """Run a read-only `nmcli -t ...` and return stdout lines; [] on any failure.
    Explicit arg list, never shell=True."""
    try:
        out = subprocess.run(["nmcli", "-t"] + args, capture_output=True, text=True,
                             timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        log.debug("nmcli %s failed: %s", args, e)
        return []
    if out.returncode != 0:
        return []
    return [ln for ln in out.stdout.splitlines() if ln != ""]


def _unescape(field: str) -> str:
    # nmcli -t escapes ':' and '\' with a backslash; undo it for display fields.
    return field.replace("\\:", ":").replace("\\\\", "\\")


def ap_capable_interfaces(config=None) -> dict:
    """``{ifname: {"exists": True, "ap_capable": bool, "reserved_reason": str,
    "state": str, "mac": str, "driver": str, "usb": bool, "path": str}}`` for every
    Wi-Fi device NM knows. Read-only. Reserved-reason combines the interface registry
    and the self-link guard (default-route / SSH) so the UI can warn before a risky
    pick. ``mac`` is the permanent one that a save pins the choice to ("" if unknown).
    ``five``: it may open a hotspot on 5 GHz now.
    Empty dict on any failure."""
    info: dict = {}
    devs: list[tuple[str, str]] = []
    for line in _nmcli(["-f", "DEVICE,TYPE,STATE", "device", "status"]):
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "wifi":
            devs.append((parts[0], parts[2] if len(parts) > 2 else ""))
    if not devs:
        return info

    # reserved-reason sources (best effort; never raise)
    busy = None
    self_link = None
    try:
        from core.state import get_interface_registry, self_link_reason
        reg = get_interface_registry(config) if config is not None else None
        busy = (lambda n: reg.busy_reason(n)) if reg is not None else (lambda n: "")
        self_link = self_link_reason
    except Exception:  # noqa: BLE001
        busy = lambda n: ""            # noqa: E731
        self_link = lambda n: ""       # noqa: E731

    adapters = iface_mod.wifi_adapters()
    for dev, state in devs:
        ap_capable = False
        for line in _nmcli(["-f", "WIFI-PROPERTIES.AP", "device", "show", dev]):
            if line.upper().endswith(":YES"):
                ap_capable = True
        reason = ""
        try:
            reason = self_link(dev) or busy(dev) or ""
        except Exception:  # noqa: BLE001
            reason = ""
        known = adapters.get(dev, {})
        info[dev] = {"exists": True, "ap_capable": ap_capable,
                     "reserved_reason": reason, "state": state,
                     "mac": known.get("mac", ""), "driver": known.get("driver", ""),
                     "usb": bool(known.get("usb")), "path": known.get("path", ""),
                     "five": adapters_mod.hotspot_channel(dev) > 0}
    return info


def existing_shared_subnets(exclude_names=()) -> list:
    """List of subnets (``a.b.c.d/pre``) already served by a shared-mode connection,
    so a new AP subnet can be checked for a clash. Read-only. [] on any failure.

    ``exclude_names``: connection names to skip — pass the caller's OWN AP profile
    (e.g. ``sentinel-mgmt-ap``) so re-enabling an already-provisioned hotspot does
    not clash with itself."""
    exclude = set(exclude_names or ())
    subnets: list = []
    names: list[str] = []
    for line in _nmcli(["-f", "NAME", "connection", "show"]):
        names.append(_unescape(line))
    for name in names:
        if name in exclude:
            continue
        method = _nmcli(["-g", "ipv4.method", "connection", "show", name])
        if not method or method[0].strip() != "shared":
            continue
        addrs = _nmcli(["-g", "ipv4.addresses", "connection", "show", name])
        got = False
        if addrs and addrs[0].strip():
            for a in addrs[0].split(","):
                a = a.strip()
                if a:
                    subnets.append(a)
                    got = True
        if not got:
            # shared with no pinned address -> NM's default subnet
            from core.provisioning import NM_SHARED_DEFAULT_SUBNET
            subnets.append(NM_SHARED_DEFAULT_SUBNET)
    return subnets


def settings_discovery(config=None, exclude_names=()) -> tuple[dict, list]:
    """Convenience: ``(iface_info, shared_subnets)`` for the save route. Returns
    ``({}, [])`` on failure so a save still proceeds (interface check is then
    deferred rather than wrongly blocking).

    ``exclude_names``: connection names the caller owns and should not clash against
    (its own AP profile), forwarded to :func:`existing_shared_subnets`."""
    try:
        return ap_capable_interfaces(config), existing_shared_subnets(exclude_names)
    except Exception as e:  # noqa: BLE001
        log.debug("settings_discovery failed: %s", e)
        return {}, []


# ── is anything acting on the switches? ─────────────────────────────────────────
PROV_UNIT = "sentinel-provisioning.service"
PORTAL_UNIT = "sentinel-portal.service"
MGMT_UNIT = "sentinel-mgmt-ap.service"
MGMT_PROXY_UNIT = "sentinel-mgmt-proxy.socket"
WEB_UNIT = "lighttpd.service"           # not ours, but it wants port 80 as the setup page does
_UNITS = (PROV_UNIT, PORTAL_UNIT, MGMT_UNIT, MGMT_PROXY_UNIT, WEB_UNIT)


def unit_states(units=_UNITS) -> dict:
    """``{unit: {"installed", "active", "at_boot", "listen"}}`` as systemd sees it. Only
    asks, changes nothing. ``listen``: the addresses of a socket, with a space between them.
    Empty dict when systemd cannot be asked."""
    try:
        out = subprocess.run(
            ["systemctl", "show", "--no-pager",
             "--property=Id,LoadState,ActiveState,UnitFileState,Listen", *units],
            capture_output=True, text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError) as e:
        log.debug("systemctl show failed: %s", e)
        return {}
    states: dict = {}
    for block in out.split("\n\n"):
        pairs = [ln.split("=", 1) for ln in block.splitlines() if "=" in ln]
        kv = dict(pairs)
        if kv.get("Id"):
            states[kv["Id"]] = {"installed": kv.get("LoadState") == "loaded",
                                "active": kv.get("ActiveState") == "active",
                                "at_boot": kv.get("UnitFileState", "").startswith("enabled"),
                                "listen": " ".join(value.split(" ")[0] for key, value in pairs
                                                   if key == "Listen")}
    return states


def forwarder_addresses(states=None) -> list:
    """Where the dashboard is offered to the management hotspot: ``["10.42.1.1:8000"]``.
    Empty when its forwarder does not run or systemd cannot be asked."""
    proxy = (unit_states() if states is None else states).get(MGMT_PROXY_UNIT, {})
    return proxy.get("listen", "").split() if proxy.get("active") else []


def offered_at(ip: str, addresses: list) -> str:
    """The one of these addresses that a hotspot with this IP can use, "" for none."""
    for address in addresses:
        host, _, port = address.rpartition(":")
        if host in (ip, "0.0.0.0", "[::]"):
            return f"{ip}:{port}"
    return ""


def how_to_offer(ip: str, addresses: list) -> str:
    """What to do so that the forwarder listens on ``ip`` as well. The old address stays, or
    whoever does this over the hotspot could not open Settings any more to finish it."""
    port = addresses[0].rpartition(":")[2] if addresses else "8000"
    return (f"add the line ListenStream={ip}:{port} below the one in /etc/systemd/system/"
            f"{MGMT_PROXY_UNIT}, then run: sudo systemctl daemon-reload && sudo systemctl "
            f"restart {MGMT_PROXY_UNIT}")


def port80_taken(proc_net: Path = Path("/proc/net")) -> bool:
    """Does a web server listen on port 80 of every address? The setup page then cannot
    get that port on the hotspot address (its own listener names one address)."""
    for table in ("tcp", "tcp6"):
        try:
            rows = (proc_net / table).read_text(encoding="ascii").splitlines()[1:]
        except (OSError, ValueError):
            continue
        for row in rows:
            cols = row.split()
            if len(cols) > 3 and cols[3] == "0A" and cols[1].endswith(":0050") \
                    and not cols[1].split(":")[0].strip("0"):
                return True
    return False


def _unit_problem(states: dict, unit: str) -> tuple:
    """``(label, sentence)`` when the service behind a switch is not there."""
    st = states.get(unit, {})
    if not states:
        return "ON, STATE UNKNOWN", "Could not ask systemd whether the service is running."
    if not st.get("installed"):
        return "ON, BUT NOT INSTALLED", (
            f"The switch is saved, but nothing on this Pi acts on it: {unit} is not "
            "installed, so no hotspot will appear. deploy/README.md says how to install it.")
    if not st.get("active"):
        return "ON, BUT NOT RUNNING", (
            f"{unit} is installed but not running, so no hotspot will appear until it is "
            "started.")
    return "", ""


UP = "HOTSPOT UP"
STUCK = "teardown_failed"       # both services: it should be down, but could not be taken down
_NO_WEB = "sudo systemctl disable --now lighttpd"


def _answer(label: str, notes: list, iface="") -> dict:
    return {"label": label, "level": "warn" if notes else "ok", "notes": notes,
            "iface": str(iface or "")}


def _stuck(runs: bool = True) -> str:
    return ("The hotspot should have been taken down, but that failed, so phones can still "
            "join it. " + ("Its service tries again every few seconds. " if runs else "")
            + "If this stays, restart the Pi.")


def _on_air(profile: str) -> bool:
    """Does NetworkManager have this hotspot up? Also True when it gives no answer."""
    active = _nmcli(["-f", "NAME", "connection", "show", "--active"])
    return not active or profile in map(_unescape, active)


def _switched_off(state, iface, states: dict, unit: str, profile: str) -> dict:
    """OFF, unless the service could not take the hotspot down. While it runs, its word is
    enough; after that the word can be old, so NetworkManager is asked. A last word "up" is no
    trouble: the service looks at the switch only every few seconds, and takes the hotspot
    along when it ends."""
    runs = bool(states.get(unit, {}).get("active"))
    if state == STUCK and (runs or _on_air(profile)):
        return _answer("OFF, BUT STILL ON THE AIR", [_stuck(runs)], iface)
    return {**_answer("OFF", []), "level": "off"}


def service_status(config=None, socket_path: str = "") -> dict:
    """What the two hotspot switches amount to on this Pi: ``{"provisioning": {"label",
    "level", "notes", "iface"}, "mgmt": {...}}``. ``level``: "off" | "ok" | "warn".
    ``iface``: the adapter a hotspot is on the air with, "" when there is none or its service
    does not say. Read-only, never raises."""
    try:
        on = prov_mod.provisioning_enabled(config) or mgmt_mod.mgmt_ap_enabled(config)
        phase, mgmt = pstate.get_phase(config), mgmt_mod.get_status(config)
        ask = on or STUCK in (phase.get("phase"), mgmt.get("state"))
        states = unit_states() if ask else {}
        return {"provisioning": _prov_status(
                    config, states, phase, socket_path or os.environ.get(
                        "SENTINEL_PROV_SOCKET", ipc.DEFAULT_SOCKET_PATH)),
                "mgmt": _mgmt_status(config, states, mgmt)}
    except Exception as e:  # noqa: BLE001 — a settings page must still open
        log.warning("service_status failed: %s", e)
        return {}


def _prov_status(config, states: dict, saved: dict, socket_path: str) -> dict:
    if not prov_mod.provisioning_enabled(config):
        return _switched_off(saved.get("phase"), saved.get("iface"), states, PROV_UNIT,
                             prov_net.AP_CON_NAME)
    unit, portal, web = (states.get(u, {}) for u in (PROV_UNIT, PORTAL_UNIT, WEB_UNIT))
    # The portal's unit wants the service, so systemd starts the two together.
    brought = unit.get("installed") and not unit.get("at_boot") and portal.get("at_boot")
    back = [f"{PROV_UNIT} is not enabled, but {PORTAL_UNIT} is, and that starts it again "
            "whenever the Pi starts. To keep the hotspot off, use the switch, or disable "
            "both."] if brought else []
    label, problem = _unit_problem(states, PROV_UNIT)
    if problem:
        return _answer(label, [problem, *back])
    label, notes, iface = "READY", [], ""
    answer = ipc.send_request(socket_path, {"action": "status"}, timeout=2.0)
    phase = answer.get("phase") if isinstance(answer.get("phase"), dict) else {}
    if not answer.get("ok"):
        label = "ON, NOT ANSWERING"
        notes.append(f"{PROV_UNIT} runs but does not answer: {answer.get('error', '')}.")
    elif phase.get("phase") == "no_hotspot":
        label = "NO HOTSPOT"
        notes.append("The connectivity probe gets no answer, and there is no hotspot: "
                     f"{phase.get('detail', '')}. If this page reached you over the internet, "
                     "the Pi is not offline but that address is blocked, so enter another "
                     "probe address in Settings.")
    elif phase.get("phase") in ("ap_up", STUCK):
        label, iface = UP, phase.get("iface")
        if phase["phase"] == STUCK:
            notes.append(_stuck())
    elif phase.get("phase") == "retrying":
        label = "HOTSPOT PAUSED"                # under a minute, for a network it knows
    notes += back
    if not unit["at_boot"] and not back:
        notes.append(f"{PROV_UNIT} is not enabled, so it will be gone after a reboot.")
    if not portal.get("active"):
        what = "not running" if portal.get("installed") else "not installed"
        notes.append(f"The setup page is missing ({PORTAL_UNIT} is {what}): a phone could "
                     "join the hotspot but not choose a Wi-Fi network there.")
    elif not portal.get("at_boot"):
        notes.append(f"{PORTAL_UNIT} is not enabled, so it will be gone after a reboot.")
    taken = port80_taken()
    rivals = web.get("at_boot") and portal.get("at_boot") and (taken or not web.get("active"))
    if taken:
        notes.append("Another web server is using port 80 on every address, so the setup page "
                     "cannot open." + ("" if rivals else
                                       f" If it is an unused lighttpd: {_NO_WEB}"))
    if rivals:
        notes.append("lighttpd and the setup page both start with the Pi, and only one of them "
                     "can have port 80. After a restart that is usually the setup page, and "
                     "lighttpd does not start. If you need lighttpd, give it another port; if "
                     f"not: {_NO_WEB}")
    return _answer(label, notes, iface)


def _mgmt_status(config, states: dict, now: dict) -> dict:
    s = mgmt_mod.load_mgmt_ap(config)
    if not s["mgmt_ap_enabled"]:
        return _switched_off(now.get("state"), now.get("iface"), states, MGMT_UNIT,
                             mgmt_mod.MGMT_AP_CON_NAME)
    label, problem = _unit_problem(states, MGMT_UNIT)
    if problem:
        return _answer(label, [problem])
    notes, iface = [], ""
    if now.get("state") in ("up", STUCK):
        label, iface = UP, now.get("iface")
        if now["state"] == STUCK:
            notes.append(_stuck())
        if now.get("warning"):
            notes.append(f"The hotspot is up, but {now['warning']}.")
    elif not now:                               # one started before it learnt to say so
        label = "ON, STATE UNKNOWN"
        notes.append(f"{MGMT_UNIT} runs but has not said whether the hotspot is up. If this "
                     f"stays, restart it: sudo systemctl restart {MGMT_UNIT}")
    else:
        label = "NO HOTSPOT"
        why = now.get("detail") if now.get("state") == "down" else ""
        notes.append(f"The hotspot is not on the air: {why}." if why else
                     "The hotspot is not on the air yet; reload in a few seconds.")
    if not states[MGMT_UNIT]["at_boot"]:
        notes.append(f"{MGMT_UNIT} is not enabled, so it will be gone after a reboot.")
    proxy, ip = states.get(MGMT_PROXY_UNIT, {}), s["mgmt_ap_ip"]
    offered = forwarder_addresses(states)
    if not proxy.get("active"):
        notes.append(f"The dashboard cannot be opened over the hotspot: {MGMT_PROXY_UNIT} is "
                     + ("not running." if proxy.get("installed") else "not installed."))
    elif offered and not offered_at(ip, offered):
        notes.append(f"The dashboard is offered on {' and '.join(offered)}, not on the hotspot's "
                     f"address {ip}. To open it there, {how_to_offer(ip, offered)}")
    return _answer(label, notes, iface)
