# The program of an extra ear

An extra ear is a small board in another room. It measures how the waves of your own devices arrive
there and tells the box, so that the Movement radar knows a home from more than one place. The box
writes this program on a board by itself when you choose *Add an ear* on the page *Radar*. You never
need anything from this folder for that.

**It has not been tried on a real board yet.** What was tried, and what was not, stands below.

## What it does

- It joins your Wi-Fi as an ordinary member, with the name and the password that the box wrote on it.
- It measures the waves of the devices that the box has put on its list, and of nobody else.
- It sends these measurements to the box, signed with a key that only this ear and the box have.
- It looks after itself. If it falls, hangs or hears nothing any more, it begins anew and says why.
- It takes a new program from the box. If that one does not work, the old one comes back by itself.
- When you choose *Forget* on the page, it writes over its settings and says nothing any more. Then no
  password and no key are left on it.

## What it never does

- It sends nothing into the air but its own packets as a member of your network. It disturbs nobody
  and asks no device anything.
- It keeps no contents of any frame, and it knows no names. What it tells of a wave is the number on
  the box's list, the strength and the shape.
- Waves of devices that are not on the list are dropped on the spot. One exception: a receipt does
  not say who sent it. If the ear does not know, it says "a receipt at this access point", and these
  are at most half of all.
- It asks nothing on the internet, has no page of its own and no Bluetooth. It answers a ping as every
  device does, and it listens at one door, UDP port 5599, where only packets with the right signature
  count.
- Without good settings it never switches its radio on.

What stands on the board can be read by whoever has it in the hand, the password of your Wi-Fi too.
If an ear is stolen: *Forget* it on the page and change that password.

## The board

An ESP32-S3 with at least 4 MB of flash. It needs no outside memory, no certain lamp, no button and no
certain kind of USB. Not covered: modules whose flash has eight data lines (WROOM-2).

| from | what | file |
|---|---|---|
| 0x0 | the chip's boot program, from Espressif | `boot.bin` |
| 0x8000 | the table of these places | `table.bin` |
| 0x9000 | nothing remembered, "begin with the first program" | `start.bin` |
| 0x10000 | the program; a second place for the next one is at 0x190000 | `ear.bin` |
| 0x310000 | the settings, written by the box | made for each ear |
| 0x311000 | the book: why it began, the last 64 times | the ear writes it |

`image/` has the finished files, because a Pi that was restored has no compiler. `image/ear.json` says
their number, size, place and SHA-256. The box compares them before it writes.

## How a talk goes

The language is `core/radio/outpost.py`; `src/talk.h` is the board's side of it.

1. The ear says hello to the box's address: every second, then every 2 and every 5 seconds. After half
   a minute without an answer it also asks the whole network, because the box may have a new address.
2. The box welcomes it. From then on both take only packets of this talk whose count goes up, so
   nothing that somebody recorded can be played again.
3. The box sends its list and says how many waves it wants. The ear sends a packet when ten waves wait,
   or a tenth of a second after the first, and every five seconds how it is.
4. If the box is silent for half a minute there are no waves any more, after a minute it is hello again.

For a new program the box says size and sum; the ear asks for it in pieces, eight at once, and writes
them beside the running program. It goes on measuring. Only when the sum is right does it start the new
one, and that one is on trial: if it does not find the box within five minutes, or falls three times,
the old one is there again. Pulling the plug in the middle does no harm, and does not count as a fall.

## What it says on USB

One line for each step, never a name, a password or an address:
`{"t":"ear","ms":2100,"program":1,"ear":123456,"say":"joined"}`

| `say` | meaning |
|---|---|
| `began REASON N` | it started, for the Nth time. Reasons: `power`, `fell`, `hung`, `update`, `alone` (heard nothing), `other` |
| `no settings` | nobody has set it up, or its settings are damaged. The radio is off. Every 5 s |
| `joined` | the Wi-Fi has taken it |
| `refused` | the Wi-Fi did not take it, or is not there. It tries again, at last every 8 s |
| `address` | it has an address in the network |
| `talks` | the box has answered |
| `waves` | the first waves are on their way |
| `forgotten` | the settings are written over |
| `no radio` | the chip's Wi-Fi did not start |

After a way back the old program says `began update` with its own number: that is how the box knows that
the new one did not stay.

## When something goes wrong

| what happens | what the ear does |
|---|---|
| the access point sends the ear away | tries again, more and more slowly, at last every 8 s |
| the access point has no power | the same after one restart, until it is back |
| connected, but nothing is heard of the access point for 3 s | starts the Wi-Fi anew; if that has not helped after 10 s, itself. Each vain time it waits longer, up to 5 minutes |
| no box for 10 minutes | starts the Wi-Fi anew, the third time itself; it never gives up |
| the program falls | notes where, starts anew at once |
| the program hangs | the watchdog ends it after 4 s, the chip's last one after 8 s |
| more than 8,000 frames a second | for ten seconds it takes only what it needs to stay in the network, and no waves; then it tries again |

Two things are told as "not known": how warm it is, because reading that can stop the chip while the
Wi-Fi works, and how busy it is, because the libraries do not count it.

## How it is built

    deploy/ear/build.sh                  the finished files, into image/
    deploy/ear/build.sh FOLDER -DX=1     a trial, into another folder

It uses the compiler and Espressif's libraries that PlatformIO left in `~/.platformio/packages`, and
changes nothing there. The same source gives the same bytes. The build refuses a program in which one
step on the way of a frame would have to wait for the flash (`note.py`). Whoever changes the program
gives it the next number, `EAR_PROGRAM` in `src/mind.h`: then the box offers it to all ears.

Who sent a frame is found by `deploy/esp-guard/src/guard_radio.h`, the same file as in the box's own
board, so a wave means the same everywhere. When that file changes, the ears keep the one that they
were tried with until somebody builds and tries them again.

| file | what |
|---|---|
| `src/talk.h` | the language |
| `src/listen.h` | whose waves these are, and the access point's clock |
| `src/mind.h` | what is sent when: the talk, the waves that wait, the update |
| `src/book.h` | why it began, and what it does when nothing is heard |
| `src/ear.cpp` | the chip: Wi-Fi, network, flash, watchdogs |

## How it was tried

    pytest tests/radio/test_ear_*.py                      the logic, on this Pi
    deploy/ear/test/emulator/run.py [SCENE ...]           the whole program, in Espressif's emulator
    deploy/ear/test/emulator/run.py hour                  an hour of floods

The emulator is the one that `deploy/esp-guard/test/emulator/get-emulator.sh` fetches. Everything in it is the
real program: both cores, the network, the flash, the restarts. Only the Wi-Fi itself and the watchdogs'
clocks are played (`test/emulator/wifi.cpp`), and every air in it is invented.

What the tests of the logic do with it: every packet of `packets.json` byte for byte, damaged and
invented ones by the thousand, a wave for each frame of a recording compared with the truth, a full
Wi-Fi, a way that loses a third of all packets, a flash that writes wrongly, a clock that begins again
after seven weeks.

What the scenes in the emulator showed on 31 December 2026:

| scene | what came out |
|---|---|
| waves | every wave of the invented devices is the right one, and has the right name |
| no settings | one line on USB, the radio is never switched on |
| the box goes and comes, with another talk too | found again each time |
| the access point goes and comes | the same |
| nothing is heard any more | first the Wi-Fi begins anew, then the board, reason `alone` |
| five planted faults: a wrong address, an abort, the Wi-Fi hangs, it hangs with interrupts off, a call that never comes back | a restart each time, with the right reason and the task in the book; waves again |
| a new program over a way that loses one packet in fifty | it starts, finds the box, stays after a power cut |
| a new program that does not find the box, or falls | the old one is there again; a power cut between is not counted |
| the power goes three times while it writes | still the old program |
| forget | password and key are nowhere in the whole flash any more |
| more frames than it wants | no waves while it lasts, no fall, waves again |
| Espressif's real Wi-Fi library | takes our settings, up to the moment in which the radio is switched on |

| measured | value | what it is worth |
|---|---|---|
| size of the program | 777,744 bytes | exact |
| from power to the first waves | 13 to 35 s, as busy as the Pi was | the emulator is many times slower than the chip: an upper bound |
| waves measured and sent, in floods | up to 790 and 305 a second, on a quiet Pi | for the same reason a lower bound |
| waves that the logic alone can hand over | 648 a second from 3,900 frames, none lost | on this Pi, without the chip |
| free memory, calm | 230,000 bytes | with the invented Wi-Fi: an upper bound |
| least free memory in floods | 191,000 bytes | the same |
| free memory when the radio is switched on | 201,272 bytes | with Espressif's real library, which takes 51,796 |

An hour of floods, once: more frames than the emulator could take, and packets in the box's name with a
wrong signature between them. No restart, 127 waves lost, and afterwards as much free memory as before.

With the real library the emulator comes as far as the radio, which it does not have. Until there the
library has taken every setting. Its buffers can want 100,000 bytes more when all of them are full
(reckoned from their number, not measured).

**Only a real board can show:** that it joins a real Wi-Fi, with WPA2 and with WPA3; how many real waves
arrive and how well; how long it takes from the plug to the first wave; how much memory the real Wi-Fi
library takes; the chip's own watchdogs, whose part is played in the emulator; that it runs for weeks.

## The first real board

Leave it on the box's USB for a few minutes before it goes to its room. The page *Radar* shows it, and so
do the lines on USB (115,200 baud): `began power 1`, `joined`, `address`, `talks`, `waves`. How many
seconds that takes on a real board nobody knows yet. Where they stop is where to look:

| it stops at | then |
|---|---|
| nothing at all | a cable that only charges, or a module with another kind of flash |
| `no settings` | the last step of the writing is missing: set it up again |
| `refused` | name or password of the Wi-Fi, or it is too far away. It hears 2.4 GHz only |
| `joined`, no `address` | the router gives it no address |
| `address`, no `talks` | the box does not hear it: a guest Wi-Fi, or a router that keeps its devices apart |
| `began fell`, `began hung` | the book says where: 4096 bytes at 0x311000 |
