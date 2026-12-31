# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What choosing the Wi-Fi (:mod:`core.wifi_choice`) asks NetworkManager, on top of what the
setup hotspot's backend does. Like that one it runs nmcli with explicit argument lists, never
raises, and is never run by the suite."""
from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import replace
from typing import Optional

from core import provisioning_iface as iface_mod
from core import provisioning_net as net
from core.provisioning_backend import JoinResult

ANSWER_SECONDS = 4.0        # a page or the panel waits for these answers


def why_not_joined(said: str, state: str = "") -> str:
    """What nmcli's error means: "password", "gone" (the network was not heard), "address" (the
    link was there, an address never came), "" when it says neither. ``state``: what the
    adapter was still doing, for when only the time was up."""
    said, state = said.strip().lower().removeprefix("error: "), state.lower()
    if said.startswith(("no network with ssid", "no access point with bssid")) \
            or "wi-fi network could not be found" in said:
        return "gone"
    if "secrets" in said or "802.1x supplicant" in said or "802-11-wireless-security." in said \
            or "invalid 'password'" in said:
        return "password"
    if "ip configuration" in said or "dhcp client" in said:
        return "address"
    if "getting ip" in state or "checking ip" in state:
        return "address"
    return "password" if state.startswith("connecting") else ""


class WifiBackend(net.NmcliBackend):
    """The provisioning service's backend."""

    def _lines(self, fields: str, *command: str) -> Optional[list]:
        return self._ask(["-t", "-f", fields, *command], timeout=ANSWER_SECONDS)

    def wifi_devices(self) -> Optional[list]:
        lines = self._lines("DEVICE,TYPE,STATE,CON-UUID,CONNECTION", "device", "status")
        rows = [(net._split_terse(ln) + [""] * 4)[:5] for ln in lines or ()]
        return None if lines is None else [
            {"ifname": dev, "state": state, "uuid": uuid, "name": name}
            for dev, kind, state, uuid, name in rows if kind == "wifi"]

    def saved_wifi(self, ifname: str) -> Optional[list]:
        lines = self._lines("UUID,TYPE,TIMESTAMP,NAME", "connection", "show")
        rows = [(net._split_terse(ln) + [""] * 3)[:4] for ln in lines or ()]
        used = {uuid: int(when or 0) for uuid, kind, when, name in rows
                if kind == "802-11-wireless" and name not in net.OUR_CON_NAMES}
        if not used:
            return None if lines is None else []
        lines = self._lines(
            "connection.uuid,connection.interface-name,802-11-wireless.ssid,"
            "802-11-wireless.mode,802-11-wireless.hidden,802-11-wireless.mac-address,"
            "802-11-wireless-security.key-mgmt",
            "connection", "show", *(word for uuid in used for word in ("uuid", uuid)))
        if lines is None:
            return None
        found, own_mac = [], iface_mod.stable_mac(ifname)
        for line in lines:
            key, value = (net._split_terse(line) + [""])[:2]
            if key == "connection.uuid":                 # the next one begins
                found.append({})
            if found:
                found[-1][key.split(".")[-1]] = value
        return [{"uuid": p["uuid"], "ssid": p["ssid"], "hidden": p.get("hidden") == "yes",
                 "key": p.get("key-mgmt", "")}
                for p in sorted(found, key=lambda p: -used.get(p["uuid"], 0))
                if p.get("ssid") and p.get("mode", "") in ("", "infrastructure")
                and p.get("interface-name", "") in ("", ifname)
                and iface_mod.norm_mac(p.get("mac-address")) in ("", own_mac)]

    def profiles(self) -> Optional[set]:
        lines = self._lines("UUID", "connection", "show")
        return None if lines is None else set(lines)

    def forget(self, uuid: str) -> bool:
        return self._ask(["connection", "delete", "uuid", uuid], timeout=10) is not None

    def heard(self, ifname: str) -> list:
        return net.parse_wifi_scan("\n".join(self._lines(
            net.SCAN_FIELDS, "dev", "wifi", "list", "ifname", ifname,
            "--rescan", "no") or ()))

    def join(self, ssid: str, password: str, ifname: str, timeout: int,
             hidden: bool = False) -> JoinResult:
        return self._explain(super().join(ssid, password, ifname, timeout, hidden), ifname)

    def activate(self, uuid: str, ifname: str, timeout: int) -> JoinResult:
        try:
            out = self._nmcli(["--wait", str(timeout), "connection", "up", "uuid", uuid,
                               "ifname", ifname], timeout=timeout + 10)
        except subprocess.TimeoutExpired:
            return self._explain(JoinResult(rc=124, reason="no answer in time"), ifname)
        except (OSError, subprocess.SubprocessError) as e:
            return JoinResult(rc=1, reason=f"cannot run nmcli ({type(e).__name__})")
        said = (out.stderr or out.stdout or "").strip().splitlines()
        # below its error nmcli prints a hint where to read more
        said = [ln for ln in said if ln.startswith("Error:")] or said
        return self._explain(JoinResult(rc=out.returncode, reason=said[-1] if said else ""),
                             ifname)

    def _explain(self, res: JoinResult, ifname: str) -> JoinResult:
        """Fill in ``why``. 3 and 124: the time was up, and NetworkManager goes on with it, so
        what the adapter is doing now is what it did not get past."""
        if res.rc == 0:
            return res
        state = next((d["state"] for d in self.wifi_devices() or () if d["ifname"] == ifname),
                     "") if res.rc in (3, 124) else ""
        return replace(res, why=why_not_joined(res.reason, state))

    def leave(self, ifname: str) -> bool:
        return self._ask(["device", "disconnect", ifname], timeout=15) is not None

    def has_address(self, ifname: str) -> bool:
        try:
            return any(ifn == ifname and not ipaddress.ip_address(ip).is_link_local
                       for ip, ifn in net._own_addresses().items())
        except (OSError, ValueError, subprocess.SubprocessError):
            return True
