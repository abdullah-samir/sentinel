# The bench: does the addition really change nothing?

The addition is linked in beside a firmware that nobody of us has seen. So it is tested beside a **stand-in**: a program of
our own that behaves like the outside of such a firmware (a console, a heartbeat, detections, answers of 5 KB, Wi-Fi
listening). Espressif's emulator runs it as real chip code, once alone and once with the addition. Both get the same bytes
typed, and both must say the same, byte for byte.

    deploy/esp-guard/test/prove.sh             everything but the last two rows of the table: an hour on a quiet Pi
    deploy/esp-guard/test/prove.sh --quick     five scenes instead of all
    deploy/esp-guard/test/prove.sh --beside 3  three scenes at the same time instead of two
    deploy/esp-guard/test/prove.sh --faults    also plants the known mistakes: each must be found
    deploy/esp-guard/test/prove.sh --long 60   also an hour without a pause
    deploy/esp-guard/test/prove.sh host        only one step: host joints real blocks way compare room restarts faults soak

It prints one table. Exit 0: all as it must be, 1: something is wrong, 2: something needed is missing. It never touches the
board, the serial port or the owner's project. Everything it builds lies in `$ESP_GUARD_BENCH` (without it in
`~/.cache/esp-guard-bench`, about 200 MB) and can be deleted at any time. The first call fetches the emulator (15.5 MB, its
checksum is compared) and compiles the framework once.

| step | what it shows |
|---|---|
| `host` | the logic alone, on this Pi, with checks for wrong memory accesses: every kind of frame at every length, floods, the proof rings against their rule, the command reader against a simple model, the longest wait of an old write (41.7 ms), also when the line changes its speed: no byte under way, silence afterwards; whose a wave is, in an invented air in which everybody waits for his turn, with receipts that get lost, frames that are not heard, repetitions, groups; weeks of listening, clocks that run over; the raw waves: byte for byte what the chip gave, with the gains and the time of their own frame, each one once, more of the lines with a beam and only while it lasts, the same share for all others, nothing while the old program speaks; the receipts that nobody can name: each one that has no name and none that has one, at its right access point, half of the rows at most while others wait; what is told after a crash: a whole line that fits, whatever stands in that memory |
| `joints` | the way in from outside: PlatformIO builds the stand-in, then once more with `join/join.py`; the project's folder and every old part stay as they are; `join/check.py` looks at the result |
| `real` | the same with the real Wi-Fi library: every joint holds there too. This program is linked, not run |
| `blocks` | the cause of the real board's falls, and that they have ended: the real Wi-Fi library gets blocks that are shorter than the wave they announce, of four kinds. With the addition's look each one goes back, each good one still brings its frame and its wave, and after `guard off` the library's own function stands in its place again; without the look the board falls. Here only the receiver is invented (`emulator/blocks.cpp`) |
| `way` | what a usual frame runs through, noted by the emulator step by step: how many instructions, and how many pieces of the slow flash (none is allowed). The second witness beside `join/check.py`, which reads the program |
| `compare` | the promise: 35 scenes, each a way in which a firmware may read, write, use the Wi-Fi driver or leave little memory |
| `room` | how much memory and stack the old program loses; that nothing is lost after 100 times on and off, and 100 times with the waves of everybody |
| `restarts` | on trial every restart brings the old program back, after `guard keep` none does; the memory of crashes; what is told after a fault and after a core that hears no interrupt any more, once, and once more with the first `guard on`; the temperature sensor never answers and the board goes on; the chip's own word is overwritten and every frame still gets through; our task stops in the middle of a line and the old program goes on |
| `faults` | 57 mistakes planted on a copy: a test that cannot fail proves nothing |
| `soak` | an hour of floods and questions without a pause |

A busy Pi makes the emulated board stand still for moments that the real one does not know. The old and the new program must
be the same in that case too, so nothing is done against it: it found three gaps in the addition that a quiet run did not show.
Only the recordings and the scene "everybody's waves, stamped at the end" have a clock that counts instructions
(`compare.calm`), which is right at any load and slow (a quarter of an hour): the raw waves come last of all, and with a load
above 15 the board of the other clock has no time for one of them. Some scenes need a moment that comes in time ("another
speed", "memory goes later"): what is wrong there on a very busy Pi has to be looked at once more, alone.

`emulator/scenes.py` holds the scenes, `emulator/compare.py` the verdict, `emulator/tape.py` the invented air,
`standin/src/air.cpp` the invented Wi-Fi driver. `record.py` renews the recordings that the tests of the Pi's side use
(`tests/radio/test_firmware_lines.py`).

## What this cannot show
- **Anything about the owner's firmware itself.** If it uses the chip in a way that no scene has, only `join/check.py` on
  the finished program and the trial on the board can tell.
- Wi-Fi reception, wave data, the native USB port, the nRF24 radios: the emulator has none of them. The invented driver
  behaves as the real one was *read* in its library, not as it was seen to run. That is also true for the order of waves and
  frames and for their equal time stamps. Whether the chip stamps a frame at its beginning or at its end stands nowhere: both
  are played, and the addition finds it out by itself. The two gain bytes of the receiver are invented as well: that the chip
  puts them there is what Espressif's own tools say.
- What a wrong speed does to a line: the emulator's has none, every byte arrives. The stand-in watches the chip's divider and
  its queue instead (scene "another speed"), and `tests/radio/test_cable.py` plays both sides with rubbish on the line, bit by
  bit. The emulator also forgets which clock the line uses, so the fast speed is 230,400 there; the usual one is put back bit for bit.
- Why the panic handler of the system itself can stand still before it prints. The emulator lets one core stop the other at any
  moment without harm; on the real chip a core that is stopped while it takes a lock keeps that part of the memory busy (the system
  says so itself, in `esp_restart_noos`). `guard_trace` is written before that place.
- The temperature sensor. Its words (`SENS`) lie in ordinary memory in the stand-in, so the system's own code runs, for the old
  program and for the addition, and only the value is invented. How long one reading takes, and how warm the board gets, only the
  board can say. A chip above 80 °C or below -10 °C, where the system changes the range of the sensor, is not played.
- Every wrong memory access. The address sanitizer does not start on this Pi. The `host` tests use the checks for undefined
  behaviour, bounds and object sizes instead, and frames that end where a page ends.
- Time, watchdogs, current. The emulator's clock depends on how busy the Pi is, so nothing here is judged by time. `way` counts
  instructions and pieces of flash instead; what they cost was reckoned from the first run on the real board (test/emulator/way.py). How long an
  old write waits is computed in `host/test_say.cpp`.
- `uart_write_bytes_with_break`: the emulator never reports the end of a break, the stand-in stops there also without us.
- Text that goes past every joint (`ets_printf`, writing into the chip's registers): a line of ours may land inside it.
  `join/check.py` warns when a program does that.
