# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The laboratory of ``helpers.py`` with invented extra ears (``simear.py``) in other rooms, all on
one clock::

    lab = EarLab(tmp_path, {"b": "Kitchen"})
    lab.ask("motion", "on"); lab.run(30)
    lab.flat.ears["b"].die(); lab.run(20)          # its charger was pulled out

:class:`Kit` stands for the helper that writes a board: the test says which step is on.
:class:`Knows` is the radar's side of the signal chain, which remembers what it got."""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from core.radio import part_motion
from core.radio.motion_ears import Ears
from core.radio.motion_signals import Signals
from core.radio.outpost_kit import Shown
from core.radio.part_motion import MotionPart
from tests.radio import simboard as sim, simear
from tests.radio.helpers import START, Lab

RATES = {sim.ROUTER: 10, sim.LAMP: 6, sim.CAMERA: 6}


class Kit:
    """What the page needs of ``outpost_kit.Kit``."""

    def __init__(self) -> None:
        self.installed, self.shown = True, Shown("off", "")
        self.why, self.orders, self.frames = "", [], 0         # why it says no, what it was asked

    def sensor_said(self, _frame: Mapping[str, Any]) -> None:
        self.frames += 1

    def begin(self) -> str:
        self.orders.append(("begin",))
        return self.why

    def write(self, room: str, network: str = "") -> str:
        self.orders.append(("write", room, network))
        return self.why

    def stop(self) -> None:
        self.orders.append(("stop",))
        self.shown = Shown("off", "")

    def state(self) -> Shown:
        return self.shown


class Knows(Signals):
    """The radar's side of the signal chain, and it remembers what it got. ``stands``: line -> ear;
    a test says who stands for whom, instead of the invented chain."""

    def __init__(self, worker: Any) -> None:
        self.waves: List[Tuple[str, Any]] = []
        self.stands: Dict[str, str] = {}
        super().__init__(worker)

    def hear_ears(self, waves: Sequence[Tuple[str, Any]], ears: Mapping[str, str], at: float
                  ) -> None:
        self.waves += waves
        super().hear_ears(waves, ears, at)

    @property
    def by_ear(self) -> Dict[str, str]:
        return self.stands or super().by_ear


class EarLab(Lab):
    def __init__(self, root: Any, rooms: Mapping[str, str], *parts: Any, addition: bool = True,
                 rates: Mapping[str, float] = RATES, **more: Any) -> None:
        # Behind the router of the lab: else their rooms would be those of another home.
        self.flat = simear.Flat(root, rooms, start=100.0, rates=rates, router=sim.ROUTER, **more)
        self.kit = Kit()
        super().__init__(root, *(parts or (MotionPart,)), addition=addition,
                         config=self.flat.config)
        self.flat.outposts._clock = lambda: self.time

    def make_ears(self, box: Any) -> Ears:
        ears = Ears(box, self.flat.outposts, path=str(self.config.root / "no-kit.sock"))
        ears.kit = self.kit
        return ears

    def _pass(self, until: float) -> None:
        passed = until - self.steady
        super()._pass(until)
        if passed > 1e-6:
            self.flat.run(passed, step=passed / max(1, round(passed / .05)) if self.flat.ears
                          else passed)
        self.flat.at = self.steady

    @property
    def motion(self) -> MotionPart:
        return self.engine.parts["motion"]

    @property
    def ears(self) -> Ears:
        return self.motion.extra

    def line(self, mac: str) -> Any:
        """The line of this device, None: it has none."""
        return next((x for x in self.motion.run.lines.all.values() if x.ident == mac.lower()), None)


def with_chain(monkeypatch: Any) -> None:
    """The radar gets :class:`Knows` in place of its side of the signal chain."""
    monkeypatch.setattr(part_motion, "Signals", Knows)


__all__ = ["EarLab", "Kit", "Knows", "RATES", "START", "with_chain"]
