# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Network: is there internet, through what, what to do when it is gone, another Wi-Fi network, when
the internet was gone, and what every network interface is doing."""
from __future__ import annotations

from typing import List, Optional

from dashboard.provisioning_discovery import PROV_UNIT
from display import net_sheets, parts, radio_parts, wifi_sheets
from display import widgets as w
from display.gfx import DIM, Canvas, choose, size_for, text_width
from display.model import Link, Model
from display.pages import Block, Clock, Page, page
from display.pi_sheets import LinkSheet, bars, link_colour, link_icon, link_words, signal_words
from display.words import size

MOST = 20                                   # interfaces that are listed


def _why(m: Model) -> str:
    """What to add to "none" or "unknown", "" for nothing."""
    lacking = net_sheets.lacks(m)
    if lacking == "internet" and not m.fault:       # whether the router answers is not known yet
        return "The Pi is connected, but the internet does not answer."
    if net_sheets.state(m)[0] != "unknown":
        return net_sheets.MISSING.get(lacking, "")
    if m.provisioning.on is False:
        return "Only Provisioning checks the internet, and it is switched off."
    if any(s.unit == PROV_UNIT and s.state not in ("", "active") for s in m.services):
        return "Only Provisioning checks the internet, and its service does not run."
    return ""


@page
class NetworkPage(Page):
    name, title, order = "network", "Network", 20
    icon = "globe"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        n = m.network
        up = next((link for link in n.links if link.uplink), None)
        out = [Block("internet", 48 if up else 20, lambda c, box, look: self._internet(
            c, box, m, up))]
        how, why = net_sheets.outcome(m, clock), _why(m)
        if net_sheets.working(m):
            out.insert(0, net_sheets.progress(m, clock))
        elif net_sheets.changing(m):
            out.insert(0, wifi_sheets.progress(m, clock))
        else:
            if how is not None:
                out.append(net_sheets.result(how))
            elif why:
                out.append(parts.text("why", why))
            if net_sheets.offline(m) and self._disturbed(m, up):
                out.append(parts.warning("disturbed", "The radio is disturbed. Restart cannot help "
                                         "while it lasts; a cable can."))
            out += [*net_sheets.restart_rows(m), wifi_sheets.row(m)]
        out += net_sheets.dropout_rows(m, clock) + radio_parts.card("reach", m)
        # the page has no ``source``: whatever cannot be read, Restart is here
        if "links" in m.failed:
            out.append(parts.warning("unread", "The interfaces cannot be read."))
        rows = [("Address", up.address)] if up and up.address else []
        rows += [("Router", n.gateway)] if n.gateway else []
        rows += [("DNS" if i == 0 else "", address) for i, address in enumerate(n.dns)]
        if up:
            rows += [(label, size(count)) for label, count in (
                ("Received", up.received), ("Sent", up.sent)) if count is not None]
        if rows:
            out.append(parts.pairs("addresses", rows))
        if n.links:
            out.append(parts.heading("interfaces", "Interfaces"))
        return out + parts.some(n.links, MOST, self._link, rest="{} more interfaces")

    @staticmethod
    def _disturbed(m: Model, up: Optional[Link]) -> bool:
        """... and is that in the way? A cable does not mind. Restart stays: we can be wrong."""
        return any(a.kind == "jam" for a in m.radio.alarms) and not (up and up.kind == "Cable")

    def moving(self, m: Model) -> float:
        return 4.0 if net_sheets.working(m) or net_sheets.changing(m) else 0.0

    @staticmethod
    def _link(i: int, link: Link) -> Block:
        return parts.row(f"link {link.name}", link.name, icon=link_icon(link), value=link.kind,
                         sub=link_words(link), colour=link_colour(link),
                         on_ok=lambda app: app.open(LinkSheet(link.name)))

    def _internet(self, c: Canvas, box, m: Model, up) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box)
        word, colour = net_sheets.state(m)
        w.icon(c, "globe", x0 + 5, y0 + 4, colour, back, size=11)
        used = c.text(x0 + 21, y0 + 13, "Internet", width=60, face="strong")
        room = x1 - w.PAD - x0 - 25 - used
        c.text(x0 + 25 + used, y0 + 13, word, width=room, face="strong", colour=colour,
               align="right", size=size_for(word, room, "strong", (11, 10)))
        if up:
            self._uplink(c, box, up, back)

    @staticmethod
    def _uplink(c: Canvas, box, up: Link, back) -> None:
        x, right, y0 = box[0] + w.PAD, box[2] - w.PAD, box[1]
        room = right - x
        if up.signal is not None:
            bars(c, right - 15, y0 + 18, up.signal, back)
            room -= 20
        c.text(x, y0 + 28, up.ssid or f"{up.kind} {up.name}".strip(), width=room, face="strong")
        if up.signal is None:
            c.text(x, y0 + 41, up.speed or "connected", width=right - x, size=10, colour=DIM)
            return
        room = right - x - (text_width(up.speed, "text", 10) + 6 if up.speed else 0)
        c.text(x, y0 + 41, choose((signal_words(up.signal), f"{up.signal} dBm"), room, "text", 10),
               width=room, size=10, colour=DIM)
        c.text(x, y0 + 41, up.speed, width=right - x, size=10, colour=DIM, align="right")
