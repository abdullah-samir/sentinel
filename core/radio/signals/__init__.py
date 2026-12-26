# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what else is in the waves.

The board hands over every wave that it measures as the chip gives it: strength and phase of 52
carriers. This package makes of them who moves, how quickly, who keeps still and breathes, and how
many there are at least. It calibrates itself at every place and all the time: each limit comes from
the noise that is measured here and now, or from the theory of chance, never from a recording.

It runs in a process of its own (``python -m core.radio.signals``), so that the dashboard, which
reads the board's serial line, never waits for it. ``worker.py`` is the only file of the package
that the dashboard's process loads; all others need numpy.

===========  ==================================================================================
``rows``     one measured wave, and how it goes through the pipe
``front``    waves in, clean streams in units of their own noise out
``still``    who keeps still: breath
``movers``   movement, speed, machines, how many at least
``mind``     puts together what these two found, and watches how often chance deceives them
``worker``   the radar's side of the pipe
===========  ==================================================================================
"""
