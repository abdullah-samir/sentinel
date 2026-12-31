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
so its addresses are looked at again every few seconds. Where nobody's question for the name can
reach it, it says the name by itself (``dashboard.lan_name``).

Its visitors are phones, not forwarders on this machine. They walk out of the Wi-Fi without a
word, and any of them can open as many connections as it likes. So the system asks on a silent
connection whether anybody is still there, and one device gets only so many (``limited``).

On when SENTINEL_DASH_LAN_PORT names a port (``dashboard.cli``). A port below 1024 needs
deploy/sysctl/60-sentinel-lan.conf, or the service would have to be root.
"""
from __future__ import annotations

import asyncio
import errno
import functools
import logging
import re
import socket
import subprocess
import time
from typing import Awaitable, Callable, Dict, List

from core import provisioning
from core.radio import settings as radio_settings
from core.scope import _is_lan
from core.tripwire.home import address_of
from dashboard.lan_name import SILENT_S, SURE_S, Name

log = logging.getLogger("sentinel.dashboard")

LOOK_EVERY = 3.0                                   # seconds between two looks at the addresses
SAYS = 2                                           # so often in that time it says its name, if at all
MOST, MOST_OF_ONE = 200, 40                        # connections at once: in all, of one device
ASK_NAME = ["busctl", "--system", "--auto-start=no", "call", "org.freedesktop.Avahi", "/",
            "org.freedesktop.Avahi.Server", "GetHostNameFqdn"]
README = "deploy/README.md, \"The dashboard in your network\""
OTHERS = 2                                         # the router and one more: then silence is strange
DEAF = ("In your network: {numbers}. Its name, {name}, may not be found there now: for {time} the box "
        "has heard nothing of what other devices say to everybody, so no question for the name "
        "reaches it. At home, unplugging the router for ten seconds often helps. In a hotel or a "
        "university it may be meant to be so.")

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
    """What the box is called in the network, "" when nobody announces it. Avahi itself is
    asked: where the name is taken, it announces another one, such as sentinel-2.local."""
    try:
        said = subprocess.run(ASK_NAME, capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    found = re.fullmatch(r's "([\w.-]+)"', said.stdout.strip())
    return found[1].lower() if found else ""


def beside(server, iface: str) -> bool:
    """Is a visitor in the network that the adapter ``iface`` is in? Then it came by the
    address of that adapter. ``server``: which of the box's addresses it used."""
    ip = address_of(iface)[0] if iface else ""
    return bool(ip) and bool(server) and server[0] == ip


@functools.cache
def limited(protocol: type) -> type:
    """``protocol``, uvicorn's class for one connection, that hangs up on a device which has too
    many open. The files that a process may have open are shared with the main port: one
    device could otherwise keep everybody out, also those who come through the tunnel."""
    class Limited(protocol):
        told = float("-inf")

        def connection_made(self, transport) -> None:
            super().connection_made(transport)
            here = [c for c in getattr(self, "connections", ()) if isinstance(c, Limited)]
            who = (self.client or ("",))[0]
            if len(here) <= MOST and sum((c.client or ("",))[0] == who for c in here) <= MOST_OF_ONE:
                return
            if time.monotonic() - Limited.told > 60:       # not a line for each of them
                Limited.told = time.monotonic()
                log.warning("too many connections at once, the last from %s: no more for now", who)
            transport.abort()
    return Limited


class Lan:
    """``open`` holds what closes the listener of each address, ``why`` what kept one from
    being opened."""

    def __init__(self, port: int, config=None) -> None:
        self.port, self._config = port, config
        self.open: Dict[str, Close] = {}
        self.why: Dict[str, str] = {}
        self.fault = ""                                # why the last look failed
        self.names: Dict[str, Name] = {}               # at each address that is open
        self._named = ""                               # its name, when it was needed last

    async def run(self, listen: Listen) -> None:
        """Follow the addresses until cancelled. ``listen`` makes the running server answer at
        one more socket."""
        while True:
            try:
                await self.look(listen)
                self.fault = ""
            except Exception as e:  # noqa: BLE001 — the main port serves on, whatever this is
                fault = str(e) or type(e).__name__
                if self.fault != fault:
                    log.warning("the local network could not be looked at: %s", fault)
                self.fault = fault
            for _ in range(SAYS):
                try:
                    await self._aloud(time.monotonic())
                except Exception as e:  # noqa: BLE001 — an aid, never a reason to stop looking
                    log.debug("the name could not be said: %s", e)
                await asyncio.sleep(LOOK_EVERY / SAYS)

    async def _aloud(self, now: float) -> None:
        """Where nobody is heard, it says its name and reminds the others of the box."""
        for x in self.names.values():
            x.listen(now)
        silent = [x for x in self.names.values() if x.silent(now) >= SILENT_S]
        due = [x for x in silent if now >= x.due]
        if due:
            self._named = await asyncio.to_thread(name)
            alone = radio_settings.load(self._config).leave_alone if self._config else ()
            for x in due:
                x.remind(alone, now)
        for x in silent:
            if self._named and x.others:
                x.say(self._named)

    async def look(self, listen: Listen) -> None:
        here = await asyncio.to_thread(addresses, self._config)
        for ip in [ip for ip in self.open if ip not in here]:
            self.open.pop(ip)()
            self.names.pop(ip).close()
            log.info("no longer in the network with the address %s", ip)
        self.why = {ip: why for ip, why in self.why.items() if ip in here}
        for ip in here:
            if ip not in self.open:
                await self._open(ip, listen)

    async def _open(self, ip: str, listen: Listen) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # Its connections inherit this: after a minute of silence the system asks whether
            # the other side is still there, and gives up a minute later.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for option, value in ((socket.TCP_KEEPIDLE, 60), (socket.TCP_KEEPINTVL, 20),
                                  (socket.TCP_KEEPCNT, 3)):
                sock.setsockopt(socket.IPPROTO_TCP, option, value)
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
            self.names[ip] = Name(ip, time.monotonic())
            log.info("open in the local network at %s", self._link(ip))

    def _reason(self, e: Exception) -> str:
        code = getattr(e, "errno", None)
        if code == errno.EADDRINUSE:
            return f"another program uses port {self.port}"
        if code in (errno.EACCES, errno.EPERM):
            return f"only root may use port {self.port} on this system ({README})"
        return getattr(e, "strerror", None) or str(e) or type(e).__name__

    def _link(self, host: str) -> str:
        return f"http://{host}" + ("" if self.port == 80 else f":{self.port}")

    def _deaf(self, now: float) -> float:
        """For so many seconds none of its networks has let anything through that is for everybody,
        though there are others. 0: something was heard, or nobody can say."""
        least = min((x.silent(now) for x in self.names.values()), default=0.0)
        others = max((len(x.others) for x in self.names.values()), default=0)
        return least if least >= SURE_S and others >= OTHERS else 0.0

    def words(self) -> dict:
        """For the Health page: ``{"level", "note"}``."""
        if self.open:
            numbers, named = [self._link(ip) for ip in sorted(self.open)], name()
            deaf = self._deaf(time.monotonic())
            if named and deaf:
                lasted = f"{deaf // 60:.0f} minutes" if deaf < 7200 else f"{deaf // 3600:.0f} hours"
                return {"level": "warn", "note": DEAF.format(
                    numbers=" and ".join(numbers), name=self._link(named), time=lasted)}
            at = (f"{self._link(named)}, or {' or '.join(numbers)} where a device does not find "
                  "that name" if named else " and ".join(numbers))
            return {"level": "ok", "note": f"In your network: {at}."}
        if self.why or self.fault:
            why = next(iter(self.why.values()), "") or f"its addresses are not known ({self.fault})"
            return {"level": "warn", "note": f"It cannot be opened in your network: {why}."}
        return {"level": "ok", "note": "The box has no address in a private network now, so it "
                                       "cannot be opened in one."}
