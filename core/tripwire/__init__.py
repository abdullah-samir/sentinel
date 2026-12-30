# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Tripwire: a few false services that nobody at home has a reason to touch, and an ear for
devices that search the network. It answers what no scan can: is something inside my network
already looking around?

Who does what:

* ``python -m core.tripwire`` (:mod:`~core.tripwire.service`) is a process of its own, because it
  talks to whoever comes. It has no secrets and may write one folder. It opens the false doors
  (:mod:`~core.tripwire.doors`, :mod:`~core.tripwire.faces`) and listens
  (:mod:`~core.tripwire.ears`), counts who asks for how many addresses
  (:mod:`~core.tripwire.search`), and puts everything that one device does in one go into one case
  (:mod:`~core.tripwire.cases`).
* The dashboard, the front panel, a scan and the command line only read what it wrote
  (:mod:`~core.tripwire.view`), and give the visitors their names (:mod:`~core.tripwire.who`).
  They change it through its settings (:mod:`~core.tripwire.settings`), which it notices at once.

What somebody types at a false door is never stored, logged or shown: only that a name or a
password was typed. Silence proves nothing: only who comes to this box is noticed.
"""
