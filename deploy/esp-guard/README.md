# The radio addition for the board

Your radio board keeps its own program, exactly as it is. Beside it comes a small addition that only
listens to Wi-Fi and tells Sentinel more about what it hears: who is there, how many beacons arrive,
the last disconnect frames as proof. It never sends anything into the air. It is off after every
start until Sentinel switches it on.

One command brings it onto the board, one command takes it away again. No file of your project is
changed.

## Where it stands

**It ran on the real board once, on 26 December 2026, on trial, for six minutes. Then the kit put the
old program back by itself.** What it found in these minutes:

- Good: the project's program and the board's were the same, every joint held, no restart, no
  crash. Of 49,252 frames one was lost. The processor was idle for 94 to 98 % of the time, 141,616
  bytes of memory were free, and listening to more did not cost the old program its beacons (0.9 %
  and 2.0 %, allowed are 5 %).
- Not good: the longest time that it worked on one frame was 62 to 90 millionths of a second in every
  report. The kit allowed 40.

The reason, reckoned afterwards from the finished program: a usual frame ran through 53 to 78 pieces
of code that lay in the slow memory of the chip, and each one takes about a millionth of a second to
fetch when it is not at hand.

Changed since then:

- All code on the way of a frame lies in the fast memory now, and `join/check.py` refuses a program
  in which one step of it does not. That costs your program about 5 KB more of its free memory.
- The addition says how long a frame takes on average and how many were slow, and the kit judges
  by that. With the numbers of 26 December it would still have said no.
- New: the temperature inside the chip, and on request ten lines a second for pictures that move.
- New: while somebody looks at such a picture the cable carries four times as much (460,800 baud
  instead of 115,200). Your program is not asked and not changed: its lines are the same, they only
  arrive sooner. When nobody looks any more, when the board restarts, or when the Pi is not heard for
  ten seconds, the cable is as before. If that does not work with your board, Sentinel notices it
  within seconds and stays at the usual speed.

**Still not proven:** this version has not run on the real board, only in Espressif's emulator beside
a stand-in program. How long a frame takes there, the temperature it says, the ten lines a second
beside your own program, and the change of the cable's speed can only be seen on the board. (The
faster speed itself is proven there: the copy of the whole memory was made with it.) That is why it
goes there on trial again.

## Before you start

- Not in the last two days before a presentation.
- The box stands on its charger, the cable of the board is plugged in. Leave both alone.
- The program on the board is the one your project gives now. If you have changed the project since,
  write it to the board first, in your usual way.
- No scan runs. While the kit works, no scan can start.
- About 35 minutes. You are needed once, after about 20 minutes, for one question.

## Start

    python3 ~/sentinel/deploy/esp-guard/guard-kit.py

You can do it over SSH or in the web terminal. The page may be closed: the work goes on. The same
command again shows it to you again.

## What happens

| step | what it does | the board |
|---|---|---|
| 1 | looks whether everything is ready | works as always |
| 2 | asks the board how it works today | is with the kit, about 1 minute |
| 3 | makes a complete copy of its memory and checks it | is with the kit, about 5 minutes |
| 4 | builds your project twice: as it is, then with the addition | works as always, up to 15 minutes |
| 5 | checks that nothing of your program was changed | works as always |
| | **the question: only `yes`, typed after it appears, goes on** | |
| 6 | writes the new program beside yours | is with the kit |
| 7 | tries it for eight minutes and compares it with step 2, also with ten lines a second and for ten seconds with the faster cable | is with the kit |

While the board is with the kit, the panel and the dashboard do not hear it. That is normal.

Your own program stays on the board. Until the end of step 7 every restart of the board brings it
back, also without the Pi. If anything is not as before, the kit puts it back by itself.

## Go back

    ~/sentinel-board/back

Asks nothing, takes a minute, works at any time and as often as you like. It needs no project, no
network, no dashboard. If the power goes meanwhile, your own program starts. Do it once after the
first installation, then install again: then you know that it works.

    ~/sentinel-board/back --everything

writes the whole copy back, with all settings of that day. It asks for `yes`. You need it only when
the first way does not help.

If nothing helps, pull the cable of the board and plug it in again.

## What it may say

| it says | what to do |
|---|---|
| Open the page ESP ... press Turn off beside Serial bridge | do that; it goes on by itself. At the end it tells you to turn it on again |
| Another program uses the port of the board | end that program (a serial monitor, for example) |
| Your project gives another program than the one on your board | write your project to the board in your usual way, see that it works, start the kit again |
| Your project does not build here at the moment | build it once in your usual way, start the kit again |
| The start program or the table on your board is not the one of your project | the same: write your project in your usual way first |
| I cannot prove that the addition leaves your program as it is | nothing was written. Show the lines below it to whoever looks after the kit |
| Your board has room for one program only | the kit cannot help: it never replaces your program |
| The files of this kit are not the tested ones | `deploy/esp-guard` was changed; bring back the version from the repository |
| Your board was not at ease while I listened | wait some minutes, start again |
| The cable is in the USB socket of the chip itself | the board has two sockets: use the one marked COM or UART |
| The board does not answer | hold BOOT, press RESET, let go of both, start again |
| The box gets too little power | put it on its charger, start again |
| A scan is running | wait until it has ended |
| The new program did not work as it should: ... | your old one runs again. The reason stands there; more in `log.txt` and `trial.txt` |
| Last time it stopped ... | power or the process was gone. The kit puts things in order first, then begins again |
| Note: ... single lines may get mixed | your program also writes to the line in a way the kit cannot see. Harmless |
| A file in ~/sentinel-board is damaged or gone | nothing was changed. To get your own program back, write your project to the board in your usual way; that removes the addition. Then start the kit again: it makes a new copy |
| I do not hear your board now | pull its cable, plug it in again, wait a minute, start `~/sentinel-board/back` |

## Your own next version

Write it to the board as you always do. That works, and it removes the addition; Sentinel then says
that the addition is not installed. Start the kit again to bring it back.

To bring a newer addition onto the board: `~/sentinel-board/back` first, then the kit.

## What is stored where

Everything lies in `~/sentinel-board`, which only you can read. **Keep it private**: the copy holds
whatever your board has stored, passwords too. It is not part of any backup that Sentinel makes and
never goes into the repository. Copy the folder once to your own computer: that helps on the day the
card of the Pi dies.

- `copies/` one folder for each copy, with the whole memory of the board (8 or 16 MB each). The kit
  never deletes one. Older ones you may delete yourself; the newest one is needed for the way back.
- `back`, `esptool`, `board.json` what the way back needs.
- `log.txt`, `trial.txt` what was done, and what the board said during the trial. In `log.txt` stand
  also the numbers of every turn of the trial: how many frames, how many of them slow, the mean, and
  whether the faster cable works (if not, nothing is wrong: the usual speed stays). They can name
  files of your project, so do not show them to others. What the kit prints on the screen names
  nothing.

## For whoever looks after it

- `guard-kit.py` the kit, `back.py` the way back (the kit copies it to `~/sentinel-board/back`).
- `join/` joins the addition to a build from outside and proves it, `src/` the addition itself,
  `test/` its proofs. The kit refuses to work with files that are not committed.
- Tests of the kit: `tests/radio/test_firmware_kit.py`.
