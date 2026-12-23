# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The five buttons: which pin is which key, and what is down, held or stuck.

Nobody can see from the software where a button sits, so the user says it once (the
set-up in display/overlays.py) and the answer is kept in data/state/front_panel.json.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from core.hardware.base import ButtonEvent
from core.hardware.gpio_buttons import PINS, pin_name

log = logging.getLogger("sentinel.panel.keys")

KEYS = ("left", "right", "up", "down", "ok")
STUCK_S = 10.0                              # nobody holds a key this long on purpose
FREE_S = 1.0                                # a stuck one counts again after so long up


# --------------------------------------------------------------------------- #
# the stored mapping
# --------------------------------------------------------------------------- #
def mapping_path(config) -> Path:
    return Path(config.root) / "data" / "state" / "front_panel.json"


def valid(mapping) -> bool:
    """Five keys on five different pins, all of them pins that have a button."""
    return (isinstance(mapping, dict) and set(mapping) == set(KEYS)
            and all(type(pin) is int and pin in PINS for pin in mapping.values())
            and len(set(mapping.values())) == len(KEYS))


def load_mapping(config) -> Optional[Dict[str, int]]:
    """``{key: pin}``, or None when there is none that can be used."""
    path = mapping_path(config)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        log.warning("%s cannot be read (%s): the buttons need to be set up again", path.name,
                    type(e).__name__)
        return None
    mapping = data.get("keys") if isinstance(data, dict) else None
    if not valid(mapping):
        log.warning("%s does not name five different buttons: they need to be set up again",
                    path.name)
        return None
    return dict(mapping)


def save_mapping(config, mapping: Dict[str, int]) -> bool:
    """All or nothing: a reader finds the old file or the new one, never half of one."""
    if not valid(mapping):
        raise ValueError("a mapping needs five keys on five different buttons")
    path = mapping_path(config)
    tmp = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "keys": {key: mapping[key] for key in KEYS}}, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError as e:
        log.error("the button set-up cannot be saved: %s", e)
        return False
    log.info("button set-up saved: %s", ", ".join(f"{k} = GPIO{mapping[k]}" for k in KEYS))
    return True


# --------------------------------------------------------------------------- #
# what the buttons are doing
# --------------------------------------------------------------------------- #
def stuck_words(pins, mapping: Dict[str, int], *, short: bool = False) -> Tuple[str, ...]:
    """Which buttons are stuck, in two parts: that they are, and what that means. A button has
    a name once the set-up knows it; until then only its pin tells which one it is.
    ``short``: each part fits on a line of its own beside an icon."""
    names = {pin: key.upper() for key, pin in mapping.items()}
    if len(pins) == 1:
        pin = pin_name(pins[0])
        if short:
            return f"{pin} is stuck:", "check its button."
        which = f"{names[pins[0]]} button ({pin})" if pins[0] in names else f"button on {pin}"
        return f"The {which} is stuck.", "It is ignored until it is released."
    if short:
        return f"{len(pins)} buttons stuck:", "GPIO" + ", ".join(str(pin) for pin in pins)
    called = [names.get(pin, pin_name(pin)) for pin in pins]
    return (f"The buttons {', '.join(called[:-1])} and {called[-1]} are stuck.",
            "They are ignored until they are released.")


class Keys:
    """Turns button events into presses, and knows which button is stuck.

    A button that reads "down" when the panel starts, or for more than ten seconds, is
    stuck: whatever it says is ignored until it has been up for a whole second (a bad
    contact lets go for a moment now and then). So a jammed key or a short circuit can
    neither confirm a question nor keep the panel busy."""

    def __init__(self) -> None:
        self.down: Dict[int, float] = {}                # pin -> since when
        self._stuck: Dict[int, Optional[float]] = {}    # pin -> up since when, None = down

    @property
    def stuck(self) -> Tuple[int, ...]:
        return tuple(sorted(self._stuck))

    def begin(self, is_down: Callable[[int], bool]) -> None:
        """Look at every button once, before the first event."""
        for pin in PINS:
            if is_down(pin):
                self._stuck[pin] = None
                log.warning("the button on GPIO%d is down at the start: ignored until it is "
                            "released", pin)

    def event(self, ev: ButtonEvent) -> str:
        """"press", "release", or "" for one that does not count."""
        if ev.pin in self._stuck:
            up_since = self._stuck[ev.pin]
            if not ev.pressed:
                self._stuck[ev.pin] = ev.at
                return ""
            if up_since is None or ev.at - up_since < FREE_S:
                self._stuck[ev.pin] = None
                return ""
            self._free(ev.pin)
        if ev.pressed:
            self.down[ev.pin] = ev.at
            return "press"
        return "release" if self.down.pop(ev.pin, None) is not None else ""

    def _free(self, pin: int) -> None:
        del self._stuck[pin]
        log.info("the button on GPIO%d is free again", pin)

    def tick(self, t: float, is_down: Callable[[int], bool]) -> bool:
        """Find the buttons that are stuck, and those that no longer are. True when
        something changed. Asks for the real level, so a lost event does no harm."""
        before = self.stuck, len(self.down)
        for pin, since in list(self.down.items()):
            if t - since < STUCK_S:
                continue
            del self.down[pin]
            if is_down(pin):                            # else its release got lost
                self._stuck[pin] = None
                log.warning("the button on GPIO%d has been down for %d s: ignored until it is "
                            "released", pin, STUCK_S)
        for pin, up_since in list(self._stuck.items()):
            if is_down(pin):
                self._stuck[pin] = None
            elif up_since is None:
                self._stuck[pin] = t
            elif t - up_since >= FREE_S:
                self._free(pin)
        return (self.stuck, len(self.down)) != before

    def next_check(self) -> Optional[float]:
        """When :meth:`tick` next has something to look at."""
        due = [since + STUCK_S for since in self.down.values()]
        due += [up + FREE_S for up in self._stuck.values() if up is not None]
        return min(due) if due else None
