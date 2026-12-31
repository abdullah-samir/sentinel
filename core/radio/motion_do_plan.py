# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the plan of the home, as a person draws it. What a plan is, is in ``floor_plan.py``."""
# While the house view is built this file belongs to part L.
from __future__ import annotations

from core.radio.motion_run import Orders


class PlanOrders(Orders):
    pass


__all__ = ["PlanOrders"]
