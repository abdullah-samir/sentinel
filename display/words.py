# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Times, sizes, counts and other people's messages in few words."""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Optional


def few(n: int) -> str:
    """A count in at most four letters: "142", "1.2k", "12k". Never rounded up."""
    if n < 1000:
        return str(n)
    return f"{n // 100 / 10:.1f}k" if n < 10_000 else f"{n // 1000}k" if n < 1_000_000 else "1M+"


def first_clause(message: str) -> str:
    """The start of a message that was written for a shell or a report, up to its first ";"
    or full stop. What follows is detail, or advice for somebody at a keyboard ("; pass
    --target CIDR"). "" when even the start is about an option of a command."""
    start = re.split(r"[;.](?=\s|$)|\s\(see\s", " ".join(message.split()), maxsplit=1)[0]
    return "" if "--" in start else start.strip()


UNPLUGGED = "Its Wi-Fi adapter is not plugged in. Plug it in, or choose another one."
NO_PASSWORD = "It has no password yet."
NO_ADAPTER = "No Wi-Fi adapter is chosen for it yet."

# What the checks behind the dashboard's settings page say, in the words of somebody who
# holds the device. A message that is not here is shown as it is.
_PLAIN = tuple((re.compile(pattern, re.DOTALL), words) for pattern, words in (
    # saved, with a warning
    (r"Interface '(\S+)' is reserved: .*(?:default route|active SSH connection).*The AP only.*",
     r"The Pi uses \1 for its own network too. While it does, the hotspot needs another free "
     "adapter."),
    (r"Interface '(\S+)' is reserved: .*(?:default route|active SSH connection).*",
     r"The Pi uses \1 for its own network too. The hotspot opens only when that is gone."),
    (r"Interface '(\S+)' is reserved: \S+ is busy — in use by (.+?)\. (?:Double-check|The AP).*",
     r"Its adapter \1 is in use by \2."),
    (r"Interface '(\S+)' is reserved: (.+?)\. (?:Double-check|The AP).*",
     r"Its adapter \1 has another use: \2."),
    # refused
    (r".*currently carries the default route.*",
     "The Pi uses this Wi-Fi adapter for its own network. Choose another one."),
    (r".*was not found on this device.*", UNPLUGGED),
    (r".*is not AP-capable.*", "Its Wi-Fi adapter cannot open a hotspot. Choose another one."),
    (r".*subnet \S+ clashes with.*",
     "Another network here already uses its addresses. Give it another address."),
    (r"(?:Set a hotspot|Set an AP) password.*", NO_PASSWORD),
    (r".*password \(WPA2 PSK\) must.*", "Its password must have 8 to 63 characters."),
    (r"(?:Choose a dedicated Wi-Fi interface|AP interface must be set).*", NO_ADAPTER),
    (r".*must NOT run on wlan0.*",
     "It needs a Wi-Fi adapter of its own, not the one that connects the Pi."),
    (r"No friendly hostname set.*", "It has no name yet: open the dashboard by its address."),
    (r"could not write settings file:.*(?:Errno 28|No space left).*",
     "The disk is full, so nothing was saved."),
    (r"could not write settings file:.*(?:Errno 30|Read-only file system).*",
     "The SD card takes no changes any more, so nothing was saved."),
    (r"could not write settings file:.*",
     "The settings file cannot be written, so nothing was saved."),
))


def plain(message: str) -> str:
    """A message of the dashboard's checks in words that need no manual."""
    text = " ".join(str(message).split())
    for pattern, words in _PLAIN:
        if pattern.fullmatch(text):
            return pattern.sub(words, text, count=1)
    return text


def ago(at: Optional[datetime], now: datetime) -> str:
    """"5 min ago", "3 h ago", "2 d ago", then the date. The Pi's clock is only right
    once it has asked the internet, so a time in the future is not a contradiction."""
    if at is None:
        return "time unknown"
    minutes = (now - at).total_seconds() / 60
    try:
        local = at.astimezone(now.tzinfo)
    except OverflowError:                           # the first or last day there is
        return "time unknown"
    if minutes < -10:
        return local.strftime("%-d %b %Y")
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{int(minutes)} min ago"
    if minutes < 24 * 60:
        return f"{int(minutes // 60)} h ago"
    if minutes < 7 * 24 * 60:
        return f"{int(minutes // (24 * 60))} d ago"
    return local.strftime("%-d %b" if local.year == now.year else "%-d %b %Y")


def moment(at: datetime, now: datetime) -> str:
    """"14:02" for today, "Thu 22:10" for the last days, then the date."""
    at = at.astimezone(now.tzinfo)
    if at.date() == now.date():
        return at.strftime("%H:%M")
    if timedelta(0) < now - at < timedelta(days=6):
        return at.strftime("%a %H:%M")
    return at.strftime("%-d %b %H:%M" if at.year == now.year else "%-d %b %Y")


def elapsed(since: Optional[datetime], now: datetime) -> str:
    """"4:09", from an hour on "1 h 12 min"; dashes when the start is not known."""
    if since is None:
        return "–:––"
    seconds = max(0, int((now - since).total_seconds()))
    return duration(seconds) if seconds >= 3600 else f"{seconds // 60}:{seconds % 60:02d}"


def wait(seconds: int) -> str:
    """A waiting time as it was set: "45 s", "10 min"."""
    return f"{seconds} s" if seconds < 120 or seconds % 60 else f"{seconds // 60} min"


def duration(seconds: Optional[int]) -> str:
    """"3 d 4 h", "2 h 11 min", "6 min"."""
    if seconds is None:
        return "unknown"
    minutes = max(0, int(seconds)) // 60
    days, hours, minutes = minutes // 1440, minutes // 60 % 24, minutes % 60
    if days:
        return f"{days} d {hours} h"
    return f"{hours} h {minutes} min" if hours else f"{minutes} min"


def size(count: Optional[int]) -> str:
    """Bytes as "11 GB" or "840 MB", in the units disks are sold in."""
    if count is None:
        return "unknown"
    if count >= 10_000_000_000:
        return f"{count / 1e9:.0f} GB"
    return f"{count / 1e9:.1f} GB" if count >= 1_000_000_000 else f"{count / 1e6:.0f} MB"


def rate(count: float) -> str:
    """Bytes per second as "0 kB/s", "840 kB/s", "1.2 MB/s" or "12 MB/s"."""
    for unit, size_of_it in (("kB/s", 1e3), ("MB/s", 1e6), ("GB/s", 1e9)):
        n = count / size_of_it
        if n < 999.5 or unit == "GB/s":
            return f"{n:.0f} {unit}" if unit == "kB/s" or n >= 9.95 else f"{n:.1f} {unit}"
