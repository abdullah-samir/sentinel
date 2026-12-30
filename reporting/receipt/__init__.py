# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scan receipt for people: how many packets a scan has sent, to whom, how fast, and
whether one of them left the network it was allowed in.

The record in ``run.stats["receipt"]`` is written by :mod:`core.receipt`, from what a witness in
the kernel has counted. Here it is only read: :mod:`~reporting.receipt.read` makes clean values of
whatever the file holds, :mod:`~reporting.receipt.words` makes sentences of them,
:mod:`~reporting.receipt.pictures` draws, :mod:`~reporting.receipt.view` puts the section of the
report together and :mod:`~reporting.receipt.shell` the text for the command line. The panel and
the live page use the first two, so everybody says the same.
"""
from reporting.receipt.read import Now, Receipt, now, read
from reporting.receipt.view import view

__all__ = ["Now", "Receipt", "now", "read", "view"]
