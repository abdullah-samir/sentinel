# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the plan of the home, as a person draws it. What a plan is, is in ``floor_plan.py``."""
# While the house view is built this file belongs to part L.
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.radio.motion_one import Row
from core.radio.motion_run import Orders, Question, Run


class PlanOrders(Orders):
    # --- hooks: when each is called stands in ``motion_run.py`` ---------------------------
    def _start_plan(self) -> None:
        pass

    def _enter_plan(self, run: Optional[Run], net: str) -> None:
        pass

    def _tick_plan(self, run: Optional[Run]) -> None:
        pass

    def _second_plan(self, run: Run, moves: bool) -> None:
        pass

    def _moved_plan(self, run: Run) -> None:
        pass

    def _fell_plan(self, run: Run) -> None:
        pass

    def _lines_plan(self, run: Run) -> None:
        pass

    def _view_plan(self, run: Optional[Run]) -> Dict[str, Any]:
        return {}

    def _pulse_plan(self, run: Run) -> Dict[str, Any]:
        return {}

    def _point_plan(self, run: Run, row: Row) -> Dict[str, Any]:
        return {}

    def _question_plan(self, run: Optional[Run]) -> List[Tuple[int, Question]]:
        return []

    def _end_plan(self, run: Run) -> None:
        pass


__all__ = ["PlanOrders"]
