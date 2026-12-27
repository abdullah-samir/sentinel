# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: what else is in the waves.

The board hands over every wave that it measures as the chip gives it: strength and phase of 52
carriers. This package makes of them who moves, how quickly, who keeps still and breathes, and how
many there are at least. It calibrates itself at every place and all the time: each limit comes from
the noise that is measured here and now, or from the theory of chance, never from a recording.

It runs in a process of its own (``python -m core.radio.signals``), so that the dashboard, which
reads the board's serial line, never waits for it. That process loads only ``worker.py`` and
``pipe.py``; all others need numpy.

===========  ==================================================================================
``pipe``     one measured wave, and how it goes from one process to the other
``rows``     waves as numbers
``front``    waves in, clean streams in units of their own noise out
``still``    who keeps still: breath
``movers``   movement, speed, machines, how many at least
``mind``     puts together what these two found, and watches how often chance deceives them
``inside``   how it calculated on one line, for a page that shows it
``worker``   the radar's side: starts the process, hands waves over, takes answers
===========  ==================================================================================
"""
