# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scan receipt: how many packets a scan sent, to which device, how fast, and whether one of
them left the network it was allowed in.

The numbers come from an independent witness inside the kernel (``deploy/sentinel-witness``), not
from the program that scans. ``deploy/RECEIPT.md`` explains it, and describes the record.

    receipt = begin(config, run_id, scope, events)      # in the thread of the scan
    ...
    run.stats["receipt"] = receipt.finish()

    live(config)                                        # the numbers so far, from any process
"""
from core.receipt.run import Receipt, begin, live, nothing

__all__ = ["Receipt", "begin", "live", "nothing"]
