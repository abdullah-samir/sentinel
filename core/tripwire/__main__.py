# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``python -m core.tripwire``: started by sentinel-tripwire.service (deploy/systemd)."""
from __future__ import annotations

import asyncio
import logging
import sys

from core.config import Config
from core.tripwire import shelf
from core.tripwire.service import serve


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    config = Config()
    folder = shelf.live_dir(config)
    if folder == shelf.RUN and not folder.is_dir():
        print("Start it with its unit: sudo systemctl start sentinel-tripwire", file=sys.stderr)
        return 2
    asyncio.run(serve(config))
    return 0


if __name__ == "__main__":
    sys.exit(main())
