# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the scan receipt on the panel: the line of a running scan, the row with the
results, and its sheet."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from display.model import Receipt, Running, Sending
from display.preview_scan import SAID, under_way

CALM = Receipt(
    "This scan sent 167,830 packets, nearly all of them to 18 devices. Nothing left the network it "
    "was allowed in, except 180 questions for names.",
    ("0 left the network",), False, (),
    (("Packets", "167,830"), ("Devices", "18"), ("Fastest second", "406"),
     ("Left the network", "0"), ("Questions for names", "180")), (),
    (("camera", "95 seconds"), ("shelf-lamp-upstairs-left", "8 min")))
OUT = replace(
    CALM, lead="This scan sent 11,207,018 packets, nearly all of them to 250 devices. 1,231 packets "
    "left the network it was allowed in, to 2 addresses.",
    line=("1,231 left the network", "1,231 went outside"), look=True,
    numbers=(("Packets", "11,207,018"), ("Devices", "250"), ("Fastest second", "1,204"),
             ("Left the network", "1,231"), ("Questions for names", "12,345")),
    places=(("198.51.100.23", "1,227"), ("2001:db8:85a3::8a2e:370:7334", "4")), silent=())
PARTLY = replace(
    CALM, lead="This receipt covers only a part of the scan. In that part it sent 144,375 packets, "
    "nearly all of them to 18 devices, and nothing left the network it was allowed in.", look=True,
    line=("only a part is counted", "a part only"), notes=("The witness counted 8 min of 13 min 32 s.",), silent=())
NONE = Receipt("This scan has no receipt of what it sent. The witness is not installed on this box.",
               ("none was written", "none"))


def add(show, over) -> None:
    from display.preview import MODEL, NOW, SCAN
    from display.preview_report import HEADER, report
    from display.receipt import _all
    from display.sheets import Text
    busy = replace(MODEL, running=Running(
        "Everything", "192.0.2.0/24", NOW - timedelta(minutes=12, seconds=34),
        began="2026-03-14T13:54:46Z", steps=under_way(2, 65, 86), stage="Port sweep, 2 of 4",
        said=SAID, devices=23, severities={"high": 1, "medium": 2, "low": 4, "info": 21}))
    for name, s in {"": Sending(83412, 212), "-outside": Sending(11207018, 1204, 31),
                    "-start": Sending(0, 0)}.items():
        show(f"scan-sending{name}", "scan", replace(busy, sending=s))

    for name, r in {"calm": CALM, "outside": OUT, "partly": PARTLY, "none": NONE}.items():
        done = report(SCAN, receipt=r, issues=(HEADER,), repairs=(), air=0)
        show(f"results-receipt-{name}", "results", replace(MODEL, report=done), offset=195)

        def opened(offset: int = 0, done=done):
            sheet = Text("Scan receipt", lambda m, clock: _all(done, m, clock))
            sheet.view.offset = offset
            return sheet
        over(f"receipt-{name}", opened)
        if name in ("calm", "outside"):
            over(f"receipt-{name}-end", lambda opened=opened: opened(999))
