# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The dashboard in the network the box is in: http://sentinel.local.

Avahi, a service of the system, tells the other devices of a network the name of the box. This
answers there, on port 80. It is the dashboard's own server with further listeners, not a
forwarder: everything works as on its main port, and each visitor comes with the real address,
so the sign-in lockout counts every device by itself and no header about the visitor is believed
(``auth.TrustedProxyMiddleware``).

One listener for each address in a private network, never one for all addresses: port 80 of the
set-up hotspot belongs to the set-up page (``dashboard.portal``), and a VPN, a container or a
public address is not the network that somebody stands in. The box moves (another Wi-Fi, a cable),
so its addresses are looked at again every few seconds.

On when SENTINEL_DASH_LAN_PORT names a port (``dashboard.cli``). A port below 1024 needs
deploy/sysctl/60-sentinel-lan.conf, or the service would have to be root.
"""
from __future__ import annotations

import asyncio
import errno
import logging
import socket
from pathlib import Path
from typing import Awaitable, Callable, Dict, Iterable, List

from core import provisioning
from core.scope import _is_lan
from core.tripwire.home import address_of

log = logging.getLogger("sentinel.dashboard")

LOOK_EVERY = 3.0                                   # seconds between two looks at the addresses
AVAHI = Path("/run/avahi-daemon/socket")           # there while somebody announces the name
README = "deploy/README.md, \"The dashboard in your network\""

Close = Callable[[], None]
Listen = Callable[[socket.socket], Awaitable[Close]]


def addresses(config=None) -> List[str]:
    """The box's own addresses in private networks, one for each adapter that has one."""
    set_up = str(provisioning.load_provisioning(config).get("ap_ip") or "")
    found = []
    for _number, iface in socket.if_nameindex():
        ip, mask = address_of(iface)
        if ip and ip != set_up and ip not in found and _is_lan(iface, f"{ip}/{mask}"):
            found.append(ip)
    return found


def name() -> str:
    """What the box is called in the network, "" when nobody announces it."""
    host = socket.gethostname().split(".")[0].lower()
    return f"{host}.local" if host and AVAHI.exists() else ""


class Lan:
    """``open`` holds what closes the listener of each address, ``why`` what kept one from
    being opened."""

    def __init__(self, port: int, config=None) -> None:
        self.port, self._config = port, config
        self.open: Dict[str, Close] = {}
        self.why: Dict[str, str] = {}

    async def run(self, listen: Listen) -> None:
        """Follow the addresses until cancelled. ``listen`` makes the running server answer at
        one more socket."""
        failed = ""
        while True:
            try:
                await self.look(listen)
                failed = ""
            except Exception as e:  # noqa: BLE001 — the main port serves on, whatever this is
                if failed != str(e):
                    log.warning("the local network could not be looked at: %s", e)
                failed = str(e)
            await asyncio.sleep(LOOK_EVERY)

    async def look(self, listen: Listen) -> None:
        here = await asyncio.to_thread(addresses, self._config)
        for ip in [ip for ip in self.open if ip not in here]:
            self.open.pop(ip)()
            log.info("no longer in the network with the address %s", ip)
        self.why = {ip: why for ip, why in self.why.items() if ip in here}
        for ip in here:
            if ip not in self.open:
                await self._open(ip, listen)

    async def _open(self, ip: str, listen: Listen) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((ip, self.port))                 # this address only, never all of them
            self.open[ip] = await listen(sock)
        except Exception as e:  # noqa: BLE001 — also a server that cannot take one more socket
            sock.close()
            why = self._reason(e)
            if self.why.get(ip) != why:                # once, not at every look
                log.warning("not open in the local network at %s: %s", ip, why)
            self.why[ip] = why
        else:
            self.why.pop(ip, None)
            log.info("open in the local network: %s", " or ".join(self._links([ip])))

    def _reason(self, e: Exception) -> str:
        code = getattr(e, "errno", None)
        if code == errno.EADDRINUSE:
            return f"another program uses port {self.port}"
        if code in (errno.EACCES, errno.EPERM):
            return f"only root may use port {self.port} on this system ({README})"
        return getattr(e, "strerror", None) or str(e) or type(e).__name__

    def _links(self, ips: Iterable[str]) -> List[str]:
        """The web address with the name first, then those with a number."""
        port = "" if self.port == 80 else f":{self.port}"
        return [f"http://{host}{port}" for host in [name(), *ips] if host]

    def words(self) -> dict:
        """For the Health page: ``{"level", "note"}``."""
        if self.open:
            at = self._links(sorted(self.open))
            tail = (", or " + " or ".join(at[1:]) + " where a device does not find that name"
                    if name() else "".join(f" and {a}" for a in at[1:]))
            return {"level": "ok", "note": f"In your network: {at[0]}{tail}."}
        if self.why:
            return {"level": "warn", "note": "It cannot be opened in your network: "
                                             f"{next(iter(self.why.values()))}."}
        return {"level": "ok", "note": "The box is in no network now, so only the Pi itself "
                                       "reaches it."}
