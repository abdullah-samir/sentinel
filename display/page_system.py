# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""System, the page the panel starts with: an alarm of the Tripwire or of the radio features, the
way to all other pages, how the power supply, the internet and the Pi are doing, with three small graphs, the
services, the panel's own settings, what runs here, restart and shutdown, and where the Pi can be
reached."""
from __future__ import annotations

from typing import List

from display import alarms, graphs, net_sheets, parts, supply, tripwire
from display.gfx import CYAN, INK, MUTED, OK, WARN
from display.keys import stuck_words
from display.model import Model, System
from display.pages import Block, Clock, Page, page
from display.pi_sheets import (SLEEP_WORDS, Power, ScreenSheet, ServicesSheet, about_sheet,
                               trouble)
from display.words import duration, size


@page
class SystemPage(Page):
    name, title, order = "system", "System", 10
    icon = "gear"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        s = m.system
        out = []
        if m.stuck:
            out.append(parts.warning("stuck", " ".join(stuck_words(m.stuck, m.keys))))
        out += [*tripwire.alarm_rows(m, clock), *alarms.rows(m, clock)]
        out += [parts.row("pages", "All pages", icon="list", on_ok=lambda app: app.open_menu()),
                supply.row(m, clock.now), net_sheets.row(m, clock.now)]
        down = any(map(trouble, m.services))
        if down:                                # else below what can be seen at first
            out.append(self._services(m))
        # the page has no ``source``: whatever cannot be read, the way to the others is here
        if "health" in m.failed:
            out += [parts.warning("unread", "How the Pi is doing cannot be read."),
                    graphs.small(m)]
        else:
            out += [graphs.small(m), parts.pairs("health", self._health(s))]
        if not down:
            out.append(self._services(m))
        out += tripwire.row(m)
        out.append(parts.row("screen", "Screen", icon="eye", value=SLEEP_WORDS.get(
            m.prefs.sleep_s, ""), on_ok=lambda app: app.open(ScreenSheet())))
        if m.buttons:
            out.append(parts.row("setup", "Set up buttons", icon="pad", ok="start",
                                 on_ok=lambda app: app.start_setup()))
        return out + [
            parts.row("about", "About", icon="device", on_ok=lambda app: app.open(about_sheet())),
            parts.row("off", "Restart or off", icon="power", on_ok=lambda app: app.open(Power())),
            parts.pairs("addresses", s.addresses) if s.addresses else
            parts.text("addresses", "No address", colour=WARN)]

    @staticmethod
    def _services(m: Model) -> Block:
        there = [s for s in m.services if s.installed and s.state]
        bad = any(map(trouble, there))
        word, colour = ("", MUTED) if not there else ("down", WARN) if bad else \
            ("fine", OK)
        return parts.row("services", "Services", icon="shield", value=word, value_colour=colour,
                         colour=WARN if bad else CYAN,
                         on_ok=lambda app: app.open(ServicesSheet()))

    @staticmethod
    def _health(s: System) -> list:
        """(label, value, colour, share for a gauge or None)"""
        rows = []
        if s.load is not None:
            rows.append(("Load", f"{s.load:.1f} of {s.cpus}", WARN if s.load > s.cpus else INK))
        if s.disk is not None:
            rows.append(("Disk", f"{size(s.disk_free)} free", graphs.fill_colour(s.disk), s.disk))
        rows.append(("Uptime", duration(s.uptime)))
        good = s.dashboard == "active"
        rows.append(("Dashboard", {"active": "running", "": "unknown"}.get(
            s.dashboard, s.dashboard), OK if good else MUTED if not s.dashboard else WARN))
        return rows
