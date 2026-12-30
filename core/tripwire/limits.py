# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every number the Tripwire decides by, in one place, each with its reason.

None of them was measured in a real home: they are chosen so that the usual tools are noticed
and what homes ordinarily do is not. ``deploy/TRIPWIRE.md`` has the table of what follows.
"""
from __future__ import annotations

MINUTE, HOUR, DAY = 60, 3600, 86400

# --- who searches the network: different addresses that one device asks for -------------------
# A phone, a TV or a lamp asks for its router and a handful of others. A search asks for all of
# them: the usual tools need 2 to 30 seconds for 254 addresses, a gentle one some minutes (first
# line), a patient one hours (second line) or a day (third).
ASKED = ((MINUTE, 20), (HOUR, 60), (DAY, 120))
# A router asks for every device that lives here, all at once after a restart, and a smart home
# hub for all it looks after. The router therefore has this from the start, and what a device did
# on its first day can raise its own limit up to here, but never further: half a network of 254
# addresses in a minute is a search, whoever does it.
ASKED_MOST = ((MINUTE, 100), (HOUR, 120), (DAY, 200))
USUAL = 1.5                 # a device's own limit: so many times the most of its first day
LEARN = DAY                 # how long the first day of a device is
# In a small network (a phone's hotspot has 14 addresses) nobody can ask for 20: there it is this
# share of all addresses, but at least so many.
SHARE, SHARE_LEAST = 0.6, 6

# --- who tries the doors of this box: different closed ports -----------------------------------
# A browser or an app on the wrong address tries one or two (80, 443). Five are a search.
PORTS = ((MINUTE, 5), (HOUR, 10))
DOORS = 3                   # so many different false doors are a search as well

# --- one case ----------------------------------------------------------------------------------
GAP = 600                   # what a device does after a longer pause is a new case
CASES_HOUR = 30             # new cases; more than that is a flood, and becomes one case
OPEN_MOST = 64              # cases that go on at the same time

# --- the doors ---------------------------------------------------------------------------------
TALKS = 32                  # connections at the same time ...
TALKS_EACH = 6              # ... and from one address: a browser opens up to six
WAITING = 16                # not yet accepted connections, for each door (the kernel holds them)
TALK_BYTES = 4096           # so much is read of one visitor, then the door closes
TALK_SECONDS = 45           # so long one visit lasts at most: time to type a name and a password
QUIET_SECONDS = 20          # ... and so long a visitor may say nothing

# --- the ears ----------------------------------------------------------------------------------
HEARD_SECOND = 500          # messages that are looked at in a second; a flood is only sampled
ASKERS = 512                # devices that are remembered at the same time

# --- keeping -----------------------------------------------------------------------------------
KEEP_DAYS = 30
DAY_BYTES = 1_000_000       # cases of one day; a flood must not fill the card
KEEP_EVERY = 120            # seconds: a case that goes on is stored again this often at most
ALIVE_EVERY = 600           # seconds between two marks "it still listens" on the card
HOLE = 120                  # a shorter pause (a restart, an update) is not called a hole

# --- telling -----------------------------------------------------------------------------------
MESSAGES_DAY = 3            # on each channel
LATE = 1800                 # an older case is not sent any more, only shown
ALARM_FOR = DAY             # so long an alarm stands on the panel unless somebody has seen it
SUGGEST = 3                 # after so many searches by one known device the page asks whether
SUGGEST_DAYS = 7            # that is all right
