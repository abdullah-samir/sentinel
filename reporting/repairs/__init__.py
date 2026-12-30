# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Repairs: from many findings to a few things to do, and a proof for each repair.

``rules``      which finding belongs to which thing to do (``workflows/repairs.yaml``)
``proof``      does a later scan prove that a finding is gone? Strict: silence is no repair
``cases``      the life of every thing to do, replayed from all stored runs
``whatif``     the grade without some of them, and which three bring most
``decisions``  what people decided: accepted until a date, or done where nothing can check it
``check``      what a check after a repair has to scan, and its verdict
``words``      every sentence the page, the report and the command line say about it

Pure but for ``decisions`` and the rule file. It scans nothing: a check is an ordinary run of
the workflow ``recheck``. ``core.baseline`` compares runs and is left as it is; what is
stricter here, and why, stands in ``proof``.
"""
