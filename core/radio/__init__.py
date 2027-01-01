# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the box hears by radio, all day: ten features around the ESP32-S3 board, the two
nRF24 radios on it, the USB Wi-Fi adapter and the Pi's own Wi-Fi link.

A feature is a *part*: one file ``part_<key>.py`` in this folder, found by itself. The parts
run inside one engine (``engine.py``), a thread of the dashboard, because the dashboard owns
the board's serial port. Everybody else (the front panel, a scan, the command line) reads what
the parts show and asks them for things through ``client.py``; that works from any process
and says so plainly when no engine is running.

  ``protocol.py``  the lines of the addition to the board's firmware, checked and typed
  ``parts.py``     what a part is
  ``engine.py``    runs the parts, and lends them the radios, a clock, files and threads
  ``client.py``    the way in for everybody outside the engine
  ``known.py``     whose is it: the address book of the scans, and the own network now
  ``history.py``   what happened, and a diary of when the box really listened
  ``settings.py``  the switches
  ``record.py``    what a scan keeps of it for the report

Everything listens; only Find it, Roll call and the movement radar also ping the own devices. The
files live in memory (``files.live_dir``) or, when they must
outlast a power cut, in ``data/state/radio``.
"""

# The features in the order in which people see them.
KEYS = ("guard", "rollcall", "proof", "find", "ears", "doors", "air", "jam", "reach", "motion")
# ... and what they are called, everywhere the same.
NAMES = {"guard": "Radio guard", "rollcall": "Roll call", "proof": "Wi-Fi alarms",
         "find": "Find it", "ears": "Ear check", "doors": "Side doors",
         "air": "Live picture of the air", "jam": "Jamming alarm", "reach": "Reach test",
         "motion": "Movement radar"}

# The steps of a scan that belong to them, and the workflows that are nothing without them.
# With SENTINEL_RADIO=0 both are gone (core/workflows.py).
STEPS = ("blue.radio_guard", "blue.reach_test", "blue.ear_check", "ml.air_recogniser",
         "blue.jam_check", "blue.roll_call", "blue.side_doors")
ONLY_RADIO = ("roll_call", "radio_check")
