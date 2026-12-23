# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``python -m display``: run the front panel, or write pictures of every page.

The panel is a service of its own (deploy/systemd/sentinel-panel.service). It ends with

* 0 after SIGTERM or Ctrl-C, with the screen black and the pins released,
* 69 when the screen, its bus or a library is not there: trying again would not help,
* 75 when another program holds the pins of the screen or of the buttons: the service
  tries again,
* 1 after an error nobody expected.
"""
from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path

EXIT_NO_HARDWARE = 69                       # EX_UNAVAILABLE; the unit does not restart on it
EXIT_BUSY = 75                              # EX_TEMPFAIL

log = logging.getLogger("sentinel.panel")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m display", description="Sentinel's front panel: a 1.8 inch screen and "
        "five buttons.")
    parser.add_argument("--preview", metavar="DIR", type=Path, help="write a picture of every "
                        "page and state to DIR, from made-up data and without any hardware")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    from core.hardware.base import HardwareBusy, HardwareMissing
    try:
        if args.preview is not None:
            from display.preview import write
            print(f"{len(write(args.preview))} pictures written to {args.preview}")
            return 0
        return run()
    except HardwareBusy as e:
        log.error("the front panel cannot start now: %s", e)
        return EXIT_BUSY
    except HardwareMissing as e:
        log.error("no front panel: %s", e)
        return EXIT_NO_HARDWARE


def run() -> int:
    from core.hardware.base import HardwareBusy, HardwareMissing
    try:
        from core.config import Config, load_env_file
        from core.hardware.gpio_buttons import GpioButtons
        from core.hardware.st7735 import ST7735
        from display.actions import readonly_from_env
        from display.app import STOP, App
        from display.facts import Facts
    except ImportError as e:                # code that is newer than what is installed
        raise HardwareMissing(f"a library it needs is missing ({e}); in the project's "
                              "folder, run: venv/bin/pip install -e .") from e

    load_env_file(Config.from_env().root)   # as the command line does; a set variable wins
    config = Config.from_env()
    readonly = readonly_from_env()
    panel = ST7735().open()
    buttons, facts = GpioButtons(), Facts(config)
    try:
        try:
            buttons.open()
        except HardwareBusy:
            raise                           # soon free again: going on would mean no buttons
        except HardwareMissing as e:
            log.error("the panel shows its pages, but no button works: %s", e)
            buttons = None
        app = App(config, panel, buttons, facts, readonly=readonly)
        if buttons is not None:
            buttons.sink = app.queue.put
        facts.notify = app.news
        for number in (signal.SIGTERM, signal.SIGINT):
            # SimpleQueue.put is safe in a handler, also while the loop waits in get()
            signal.signal(number, lambda *_: app.queue.put(STOP))
        facts.start()
        log.info("front panel ready%s; buttons %s", " (read-only)" if readonly else "",
                 "missing" if buttons is None else "set up" if app.mapping else "not set up yet")
        app.run()
        log.info("front panel stopped")
        return 0
    finally:
        facts.stop()
        if buttons is not None:
            buttons.close()
        panel.close()                       # draws black


if __name__ == "__main__":
    sys.exit(main())
