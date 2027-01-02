# The radio addition for the board

Your radio board keeps its own program, exactly as it is. Beside it comes a small addition that only
listens to Wi-Fi and tells Sentinel more about what it hears: who is there, how many beacons arrive,
the last disconnect frames as proof. It never sends anything into the air. It is off after every
start until Sentinel switches it on.

One command brings it onto the board, one command takes it away again. No file of your project is
changed.

## Where it stands

**It has been on the real board since the afternoon of 26 December 2026.** It took two tries that day.

The first one went back by itself after six minutes, as it should. Nearly everything was good: every
joint held, no restart, one of 49,252 frames was lost. But the longest time that it worked on one
frame was 62 to 90 millionths of a second in every report, and the kit allowed 40. The reason: a usual
frame ran through 53 to 78 pieces of code in the slow memory of the chip, and each one takes about a
millionth of a second to fetch when it is not at hand.

So all code on the way of a frame lies in the fast memory now, and `join/check.py` refuses a program in
which one step of it does not. That costs your program about 5 KB more of its free memory. The
addition also says how long a frame takes on average and how many were slow, and the kit judges by
that: with the numbers of the first try it would still have said no.

The second try passed all eight minutes and stayed:

| what the kit measured | first try | second try | allowed |
|---|---|---|---|
| work on one frame, on average | not said | 2 to 3 millionths of a second | below 20 |
| the longest single time | 62 to 90 | 17 | below 500 |
| frames that took 40 or longer | not said | 0 of 26,593 | 1 in 50 |
| idle time of the processor | 94 to 98 % | 97 to 99 % | |
| free memory, addition off / on | 162,644 / 141,616 bytes | 157,720 / 136,692 bytes | 65,536 at least |
| your program's heartbeat beside ten lines a second | not tried | 1 thousandth of a second late | 1 second |

Changed since then, step by step. All of it is on the real board, the last step since 2 January 2027, each
after a trial of its own:

- While somebody looks at a picture that moves, the cable carries four times as much (460,800 baud
  instead of 115,200). Your program is not asked and not changed: its lines are the same, they only
  arrive sooner. When nobody looks any more, when the board restarts, or when the Pi is not heard for
  ten seconds, the cable is as before. If that does not work with your board, Sentinel notices it
  within seconds and stays at the usual speed.

- While the Movement radar is on, the board measures the waves of every device and access point that
  it can hear on its channel, not only those of the router. A device confirms each message with a
  short receipt that does not name its sender; the board knows him by the message just before it and
  by the time, and leaves out every receipt that it is not sure of. This takes about 40 KB of memory
  while the radar is on, only when your program keeps 64 KB, and gives them back afterwards; the 1.5 KB
  of new code are there all the time.

- On the faster cable the board also sends these waves themselves, exactly as the chip measured them,
  up to about 200 a second, each with its time and with the two gains that the receiver had set. The
  Pi can ask for more samples of up to three lines (`guard beam`, for five seconds). What your program
  says always goes first: a wave goes out only when your program has been silent for three
  thousandths of a second. Nothing of the receiver is changed, its gains are only read.

- Most devices of a home answer so quickly or so weakly that only their receipts can be heard, and a
  receipt does not name its sender. These waves go to the Pi as well, only with the number of the
  access point that the receipt was for: at most 150 a second, at most half of all while others
  wait. The Pi sorts them by what they look like and finds out whose they are by asking one device
  after the other. The board itself does not guess. The Pi's own receipts are the strongest and of
  no use; `guard waves on -40` leaves away everything of this kind above -40 dBm.

- On 26 December at 22:36, after 5 h 45 min, the board stood still for nine seconds and started
  again by itself, without a word about it. The reason is **not proven**. Two things changed because
  of it. The addition no longer reads the temperature through the system: that reading waits for the
  sensor with all interrupts of its core switched off, without an end, and other people's boards of
  this kind have hung there while Wi-Fi was on. And the board notes what it is doing in the piece of
  its memory that a restart leaves alone. After a restart that nobody asked for it says one line
  about it (`guard_trace`): the last steps of the addition, and where each core was when the system
  gave up.

- On 27 December this note told where the board had fallen: in the chip's own code, which Wi-Fi's
  interrupt runs through for every received frame. The word in the chip's memory that shows the way
  there had been overwritten; other people's boards of this kind fell at the same place. Who writes
  there is not known. Now each frame looks at that word first, and what stood there is put back.
  Then `guard_status` says `mended`: how often, and what was found there and beside it.

The last trial measured all of it together: none of 53,609 frames took 40 millionths of a second or
longer (2 to 3 on average, 30 at most), your program's heartbeat was at most one thousandth of a second
late, the faster cable worked, and in ten seconds 867 waves came as the chip measured them, 259 of
them receipts without a name.

- **Why the board restarted while it measured waves was found on 1 January 2027.** The chip writes each
  frame that it hears into a block of memory: a head, the wave, the frame. Now and then the head announces
  a wave that is not there. The Wi-Fi library of the chip's maker then takes "written minus head minus
  wave" bytes out of the block, never asks whether that is less than nothing, and copies 4 GB over
  everything that lies behind. Thirty-four falls of the real board were compared with the machine code:
  their notes name the places that such a copy destroys, and two of them stand in the copy itself. In the
  emulator, with the real library, one such block brought the board down in 32 of 32 tries, with the same
  notes. Somebody else's board of this kind falls at the same place (espressif/esp-csi, pull request 273),
  and no newer library asks either.

  So the addition looks at each block before the library gets it, as long as waves are measured. One that is
  too short goes back to the chip, as the library itself does it with a broken frame. No wave is lost by
  that: there is none in it. Every other block goes on untouched. `guard_blocks` says how many went back,
  and what stood in the last one. The look takes about thirty instructions for each frame, and when the
  addition is off the library's own function stands there again.

  **In its first night on the real board** it measured for five hours, most of them with the Movement radar on
  and six times through the flood that comes at 14 minutes past each hour at this place. The board did not
  fall once. More than 900 short blocks came, in more than 150 different minutes. Of 285 of them everything was
  noted, and each one would have brought the board down. An hour before, the version without the look had fallen twice
  within its first seconds of measuring, and on the evening before 186 times in 33 minutes. For each 100 frames
  the radar got 84.5 waves, as before (84.1 and 84.3).

  The blocks also tell where they come from. Each held a whole frame of 84 to 124 bytes out of a group, as a
  device sends them that downloads much. The chip announces the wave for every frame of a group, and now and
  then it does not write it.

**Not known:** why it does not write it then. **Not proven:** a chip above 80 °C, and how exact its
temperature is (it said 28 to 45 °C). Every new version goes there on trial again.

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
| 7 | tries it for eight minutes and compares it with step 2, also with ten lines a second, for fifteen seconds with the waves of everybody and for ten with the faster cable | is with the kit |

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
  also the numbers of every turn of the trial: how many frames, how many of them slow, the mean, what
  came of the waves of everybody and of the raw ones, and whether the faster cable works (if not, nothing is wrong: the
  usual speed stays). They can name
  files of your project, so do not show them to others. What the kit prints on the screen names
  nothing.

## For whoever looks after it

- `guard-kit.py` the kit, `back.py` the way back (the kit copies it to `~/sentinel-board/back`).
- `join/` joins the addition to a build from outside and proves it, `src/` the addition itself,
  `test/` its proofs. The kit refuses to work with files that are not committed.
- Tests of the kit: `tests/radio/test_firmware_kit.py`.
