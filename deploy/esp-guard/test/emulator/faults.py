# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Mistakes that somebody could make in the addition, planted on a copy: each must be found.

A test that cannot fail proves nothing. An earlier bench said "the same" while its joint at the
callback was dead; only a planted mistake that nobody noticed showed it. So run these whenever
the bench or the addition changes. The real sources hold no switches for this: a mistake is a
replacement of text that must fit exactly once, and when it no longer fits this says so.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

from build import GUARD, Joined, picture

sys.path.insert(0, str(GUARD / "join"))
import blocks                                                 # noqa: E402
import check                                                  # noqa: E402
import compare                                                # noqa: E402
import restarts                                               # noqa: E402
from chip import Chip, NoStart                                # noqa: E402
from scenes import scenes                                     # noqa: E402

HOST = "host:"                             # found by a host test instead of a scene
FLASH = "join/check.py"                    # ... or by the proof that no frame waits for the flash
LIBRARY = "the real library"               # ... or by the real Wi-Fi library, which gets a wrong block

Change = Tuple[str, str, str]              # file, the text there, the text instead


@dataclass(frozen=True)
class Fault:
    name: str
    where: str                             # the scene, "host:" and the test, FLASH or LIBRARY: who finds it
    changes: Tuple[Change, ...]


def _in_guard(old: str, new: str) -> Tuple[Change, ...]:
    return (("guard.cpp", old, new),)


WRITE = "  const int r = __real_uart_write_bytes(uart, from, n);\n"
READ = "  const int r = __real_uart_read_bytes(uart, to, n, wait);\n"
OLD_FIRST = "  if (theirs && !(now.withheld >> type & 1)) theirs(buf, type);\n"
OUR_WRITE = "    return __real_uart_write_bytes(UART_NUM_0, s, static_cast<size_t>(n));\n"
BEGIN = "    ours = yes && line_end && !writers;\n"
OLD_WAITS = "constexpr uint32_t OLD_WAITS_MS = 1000;"

# Old writes that wait only one millisecond for the end of our line and then go on. No mistake:
# through the serial driver the order must hold in this case too, and an ordinary run shows it
# only by chance, when the board stands still for a second.
IMPATIENT = ("guard.cpp", OLD_WAITS, "constexpr uint32_t OLD_WAITS_MS = 1;")
WAITS_FOR_EVER = ("guard.cpp", OLD_WAITS, "constexpr uint32_t OLD_WAITS_MS = portMAX_DELAY;")
# Our task stops for ever in the middle of a line, with the lock in its hands.
DIES = ("guard.cpp", OUR_WRITE,
        "    static int k;\n"
        "    if (++k < 4) return __real_uart_write_bytes(UART_NUM_0, s, static_cast<size_t>(n));\n"
        "    __real_uart_write_bytes(UART_NUM_0, s, static_cast<size_t>(n / 2));\n"
        "    for (;;) vTaskDelay(1000);\n")

# The temperature by the system's own reading, as it was until the crash of 26 December.
WAITS_FOR_THE_SENSOR = ("guard.cpp", "  const int value = ask_the_sensor();\n",
                        "  (void)ask_the_sensor;\n"
                        "  const int value = (temp_sensor_get_raw_value(nullptr) * 10000 + 209585)"
                        " / 4386;\n")

FAULTS = (
    Fault("our line does not wait for the end of an old one", "everything",
          _in_guard(BEGIN, "    ours = yes && !writers;\n")),
    Fault("our line does not mind who is just writing", "two tasks mix",
          _in_guard(BEGIN, "    ours = yes && line_end;\n")),
    Fault("one byte lost in every 5,000th write", "long",
          _in_guard(WRITE, "  static uint32_t k;\n"
                           "  const bool less = ++k % 5000 == 0 && n > 1;\n"
                           "  const int r = __real_uart_write_bytes(uart, from, less ? n - 1 : n)"
                           " + less;\n")),
    Fault("a read byte is lost now and then", "everything",
          _in_guard(READ, "  static uint32_t k;\n"
                          "  int r = __real_uart_read_bytes(uart, to, n, wait);\n"
                          "  if (r == 1 && ++k % 400 == 0)\n"
                          "    r = __real_uart_read_bytes(uart, to, n, wait);\n")),
    Fault("data frames all the time while waves are measured", HOST + "trace",
          (("guard_radio.h", "  return since_ms < LEARN_FIRST_MS || since_ms % LEARN_EVERY_MS < LEARN_MS;\n",
            "  return since_ms >= 0;\n"),)),
    Fault("the overwritten word of the chip is not put back", HOST + "trace",
          (("guard_talk.h", "    M::put(word, good);\n", ""),)),
    Fault("a table that Wi-Fi has given back is put back", HOST + "trace",
          (("guard_talk.h", "    if (!good || !fits<M>(good)) return;      // nothing better is known\n",
            "    if (!good) return;\n"),)),
    Fault("our task rests while old writers wait for it", HOST + "say",
          (("guard_talk.h", "      const int wrote = ours ? p.write(line, n) : 0;\n",
            "      if (ours) p.rest(300);\n"
            "      const int wrote = ours ? p.write(line, n) : 0;\n"),)),
    Fault("every 10,000th frame is not handed on", "everything",
          _in_guard(OLD_FIRST, "  static uint32_t k;\n"
                               "  if (theirs && !(withheld >> type & 1) && ++k % 10000)\n"
                               "    theirs(buf, type);\n")),
    Fault("a frame is changed before the old callback gets it", "everything",
          _in_guard(OLD_FIRST, "  if (type == WIFI_PKT_DATA)\n"
                               "    static_cast<wifi_promiscuous_pkt_t*>(buf)->payload[5] ^= 1;\n"
                               + OLD_FIRST)),
    Fault("a write gives back a wrong number", "reads waits for ever",
          _in_guard(WRITE, "  int r = __real_uart_write_bytes(uart, from, n);\n"
                           "  if (r > 9 && from != nullptr) r--;\n")),
    Fault("the old callback gets frames that only we asked for", "everything",
          _in_guard(OLD_FIRST, "  if (theirs) theirs(buf, type);\n")),
    Fault("it says that it is on without memory", "20000 bytes free",
          _in_guard("    if (!room) { refused = \"memory\"; return; }\n",
                    "    if (!room) { static Room spare; room = &spare; }\n")),
    Fault("the addition says nothing", "everything",
          _in_guard(OUR_WRITE, "    (void)s; return n;\n")),
    Fault("a line of 481 bytes", "all lines",
          _in_guard(OUR_WRITE, "    static char big[481];\n"
                               "    if (n < 300)\n"
                               "      return __real_uart_write_bytes(UART_NUM_0, s, n);\n"
                               "    memset(big, ' ', 481); memcpy(big, s, n - 2);\n"
                               "    big[479] = '}'; big[480] = '\\n';\n"
                               "    __real_uart_write_bytes(UART_NUM_0, big, 481); return n;\n")),
    Fault("what a dropped line said is lost", HOST + "talk",
          (("guard_talk.h", "  void failed(Radio&, uint32_t then) {\n",
            "  void failed(Radio& r, uint32_t then) {\n"
            "    if (what != Say::NOTHING) { went(r, then, 7); return; }\n"),)),
    Fault("one helper on the way of a frame lies in the flash", FLASH,
          (("guard_radio.h", "  GUARD_FAST void followed(",
            "  __attribute__((noinline)) void followed("),)),
    Fault("the compiler may take a small piece out of line", FLASH,
          (("guard_radio.h", "#define GUARD_TINY __attribute__((always_inline)) inline",
            "#define GUARD_TINY inline"),)),
    Fault("a table on the way of a frame lies in the flash", FLASH,
          (("guard_radio.h", "    if (iv == p.iv || iv < 20 || iv > 1000)",
            "    static const uint16_t most[] = {1000, 900, 800, 700, 600, 500, 400, 300};\n"
            "    if (iv == p.iv || iv < 20 || iv > most[p.jumps & 7])"),)),
    Fault("slow frames are not counted", HOST + "times",
          (("guard_radio.h", "      if (cycles >= slow_from) v.slow++;\n", ""),)),
    Fault("a live line tells the frames of the last one again", HOST + "talk",
          (("guard_talk.h", "live_before = live_now; live_ms", "live_ms"),)),
    Fault("a receipt counts for the frame before, whenever that was", HOST + "waves",
          (("guard_radio.h", "late >= ANSWER_FROM_US &&\n           late <= ANSWER_UNTIL_US;",
            "late >= ANSWER_FROM_US;"),)),
    Fault("a receipt for somebody else counts, too", HOST + "waves",
          (("guard_radio.h", "    const bool his = w.before.answer == sub && same(w.before.by, to);",
            "    const bool his = w.before.answer == sub;"),)),
    Fault("a receipt is its own access point's, whomever the device has just talked to",
          HOST + "waves",
          (("guard_radio.h", "|| (his && !same(w.before.to, s.bssid))) return", ") return"),)),
    Fault("what the devices of a repeater answer counts for the access point behind it",
          HOST + "waves",
          (("guard_radio.h", "sub == 13 && find(points, to) < 0 ?", "sub == 13 ?"),)),
    Fault("a wave is given to the next frame, whatever its stamp", HOST + "waves",
          (("guard_radio.h", "if (e.us == us && e.waits)", "if (e.us && us && e.waits)"),)),
    Fault("the waves of the last owner count for the next one", HOST + "talk",
          (("guard_talk.h", "    return told[s.line].what && told[s.line].gen == s.gen;",
            "    return told[s.line].what;"),)),
    Fault("the raw waves come on the usual line, too", "everybody's waves",
          (("guard.cpp", "    room->talk.quick_line = fast && sure;\n",
            "    room->talk.quick_line = true;\n"),
           ("guard.cpp", "gather(now, up, fast && sure);",
            "gather(now, up, true);"))),
    Fault("the gains are those of another frame", HOST + "raw",
          (("guard_radio.h", "    s.v.agc = e.agc;\n    s.v.fft = e.fft;\n",
            "    s.v.agc = early[next].agc;\n    s.v.fft = early[next].fft;\n"),)),
    Fault("the time of a raw wave is that at which we got it", HOST + "raw",
          (("guard_talk.h", "static_cast<int32_t>(up_us - clock.ours(s.us));",
            "static_cast<int32_t>(since(now, s.ms) * 1000 + up_us * 0);"),)),
    Fault("a beam never ends", HOST + "raw",
          (("guard_talk.h", "    if (beams && now - beam_ms >= BEAM_MS) aim(nullptr, 0, now);\n",
            ""),)),
    Fault("a new beam does not end the one before", HOST + "raw",
          (("guard_radio.h", "    memset(beam, 0, sizeof(beam));\n",
            "    if (!many) memset(beam, 0, sizeof(beam));\n"),)),
    Fault("a raw wave is told twice", HOST + "raw",
          (("guard_talk.h", "for (int k = 0; k < rows; k++) drop(raw[in[k]]); }",
            "if (rows) drop(raw[in[0]]); }"),)),
    Fault("a receipt that nobody can name gets one all the same", HOST + "waves",
          (("guard_radio.h", "const uint32_t how = nameless ? NAMELESS :",
            "const uint32_t how ="),)),
    Fault("an access point's CTS for itself counts as a receipt without a name", HOST + "waves",
          (("guard_radio.h", "receipt && !m && sub == 13;", "receipt && !m;"),)),
    Fault("the receipts without a name go out before all others", HOST + "raw",
          (("guard_talk.h", "(nameless(s) != was_nameless ? 2 : 0)", "(nameless(s) ? 2 : 0)"),)),
    Fault("no limit for the receipts without a name", HOST + "raw",
          (("guard_talk.h", "!nameless(s) || part < PART;", "!nameless(s) || now;"),)),
    Fault("the limit of `guard waves on` is forgotten", HOST + "raw",
          (("guard_talk.h", "      if (nameless(got) && got.rssi > loudest) continue;\n", ""),)),
    Fault("the board's own scores count receipts without a name", HOST + "raw",
          (("guard_talk.h", "      if (nameless(got)) continue;", "      //"),)),
    Fault("the board's own scores count the samples of a beam", HOST + "raw",
          (("guard_talk.h", "      if (got.rate & MORE) continue;", "      //"),)),
    Fault("a raw wave goes out between two pieces of what the old program says", HOST + "raw",
          (("guard_talk.h", "all && quick_line && calm && all->raw_due(now)",
            "all && quick_line && all->raw_due(now)"),)),
    Fault("the raw waves stand behind old bytes in a queue of the driver", HOST + "say",
          (("guard_talk.h", "(!last || p.still(0));", "(!last || n > 0);"),)),
    Fault("the two clocks are not asked at the same moment", HOST + "raw",
          (("guard_talk.h", "    if (ticks() == now) return now;\n", "    return now;\n"),)),
    Fault("the memory for everybody's waves is not given back", "everybody's waves",
          _in_guard("  heap_caps_free(hall);\n", "")),
    Fault("everybody's waves never end by themselves", "everybody's waves",
          _in_guard("  if (!scarce && now - hall_ms < WAVES_MS) return;\n",
                    "  if (!scarce) return;\n")),
    Fault("the copy of a wave lies in the flash", FLASH,
          (("guard_radio.h", "GUARD_FAST inline void carriers(",
            "__attribute__((noinline)) inline void carriers("),)),
    Fault("a short block goes on to the library", HOST + "blocks",
          (("guard_talk.h", "    if (there < before) return state == 0x40 || (state & 0xf8) == 0x78;\n",
            ""),)),
    Fault("a block that has room for its wave alone is long enough", HOST + "blocks",
          (("guard_talk.h", "    if (there < before) return state", "    if (there < before - LENGTH) return state"),)),
    Fault("the shortest good block is kept from the library", HOST + "blocks",
          (("guard_talk.h", "    if (there < before) return state", "    if (there <= before) return state"),)),
    Fault("the look at each block does not stand in the library's table", LIBRARY,
          _in_guard("  watch_the_blocks(true);                     // before the first wave",
                    "                                              // before the first wave")
          + _in_guard("  if (waves_set) watch_the_blocks(true);", "  ")),
    Fault("the library's own function does not come back", LIBRARY,
          _in_guard("    if (watching) watch_the_blocks(false);\n", "")),
    Fault("a short block is noted, and the library gets it all the same", LIBRARY,
          _in_guard("  wDev_DiscardFrame(last, many);\n}", "  wDev_ProcessRxSucData(last, many);\n}")),
    Fault("the silence after a change of the speed is too short", HOST + "say",
          (("guard_talk.h", "SILENCE_MS = 26;", "SILENCE_MS = 12;"),)),
    Fault("the speed changes before the last byte is out", "another speed",
          _in_guard("    return uart_wait_tx_done(UART_NUM_0, ms) == ESP_OK &&\n"
                    "           uart_wait_tx_done(UART_NUM_0, 0) == ESP_OK;\n",
                    "    (void)ms; return true;\n")),
    Fault("nobody is heard at the new speed and it stays all the same", "another speed",
          _in_guard("(sure ? FAST_MS : UNSURE_MS)", "FAST_MS")),
    Fault("the old program may write while the speed changes", HOST + "say",
          (("guard_talk.h", "            p.rest(SILENCE_MS);\n",
            "            p.give();\n            p.rest(SILENCE_MS);\n"),)),
    Fault("we take the driver of the temperature sensor for ourselves",
          "it reads the temperature too",
          (("guard.cpp", '#include "soc/sens_struct.h"\n',
            '#include "soc/sens_struct.h"\n#include "driver/temperature_sensor.h"\n'),
           ("guard.cpp", "  temperature_sensor_power_acquire();\n",
            "  static temperature_sensor_handle_t sensor;\n"
            "  const temperature_sensor_config_t r = TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 50);\n"
            "  if (!sensor) temperature_sensor_install(&r, &sensor);\n"
            "  temperature_sensor_power_acquire();\n"))),
)


def planted(name: str, joined: Joined, *changes: Change) -> Path:
    """A copy of the addition with these changes; the folder of its sources."""
    copy = joined.base.folder / "variants" / name.replace(" ", "-").replace(",", "")
    for part in ("src", "test/host", "test/standin/src"):
        shutil.copytree(GUARD / part, copy / part, dirs_exist_ok=True)
    for file, old, new in changes:
        path = copy / "src" / file
        text = path.read_text()
        if text.count(old) != 1:
            raise SystemExit(f"'{name}' does not fit any more: {text.count(old)} places in {file} "
                             f"look like {old[:60]!r}")
        path.write_text(text.replace(old, new))
    return copy


_plain: Dict[str, compare.Run] = {}        # one run without the addition for all faults of a scene


def look_for(fault: Fault, joined: Joined) -> Tuple[bool, str]:
    """(found, how)."""
    copy = planted(fault.name, joined, *fault.changes)
    if fault.where.startswith(HOST):
        done = subprocess.run([str(copy / "test/host/run.sh"), fault.where[len(HOST):]],
                              env=dict(os.environ, ESP_GUARD_BENCH=str(copy / "bench")),
                              capture_output=True, text=True)
        wrong = [line for line in done.stdout.splitlines() if "WRONG" in line]
        found = done.returncode != 0 and "error:" not in done.stderr
        return found, (wrong or [""])[0].strip()[:160]
    if fault.where == FLASH:
        folder = joined.variant(copy.name, copy / "src/guard.cpp")
        proof = check.Proof()
        check.prove_way(check.Program(folder / "firmware.elf"),
                        check.LinkMap(folder / "firmware.map"), str(folder / "guard.o"),
                        folder / "guard.ci", proof)
        return bool(proof.open), "".join(line.strip() for line in proof.lines)[:160]
    if fault.where == LIBRARY:
        folder = joined.variant(copy.name, copy / "src/guard.cpp")
        bad, _ = blocks.with_the_look(picture(blocks.program(folder / "guard.o", copy.name)), 2)
        return bool(bad), (bad or [""])[0][:160]
    scene, plain = scenes()[fault.where], picture(joined.plain)
    if scene.name not in _plain:
        _plain[scene.name] = compare.play(plain, scene, False)
    flash = picture(joined.variant(copy.name, copy / "src/guard.cpp"))
    try:
        found = compare.compare(plain, flash, scene, _plain[scene.name]).bad
    except NoStart as fault_:
        found = [str(fault_)]
    if any(b.startswith(compare.ALREADY) for b in found):
        return False, "the run without the addition was not as it must be"
    return bool(found), (found or [""])[0][:160]


def impatient(joined: Joined) -> compare.Verdict:
    """The comparison with old writes that hardly ever wait for the end of our line."""
    copy = planted("impatient", joined, IMPATIENT)
    flash = picture(joined.variant(copy.name, copy / "src/guard.cpp"))
    return compare.compare(picture(joined.plain), flash, scenes()["two tasks mix"])


def when_our_task_dies(joined: Joined, wait_for_ever: bool = False) -> str:
    """The old program must go on when our task stops with the lock in its hands: "" or what is
    wrong. ``wait_for_ever``: with the planted mistake that an old write waits without a limit."""
    changes = (DIES, WAITS_FOR_EVER) if wait_for_ever else (DIES,)
    name = "waits for ever" if wait_for_ever else "our task dies"
    copy = planted(name, joined, *changes)
    flash = picture(joined.variant(copy.name, copy / "src/guard.cpp"))
    with Chip(flash, "beat=700 det=400") as chip:
        chip.boot().turn(1)
        for _ in range(6):
            chip.say(b"guard status\n")
            chip.turn(1)
        at = len(chip.out)
        if not chip.ask(b"status", b'"status_result"', 30) \
                or not chip.ask(b"diag", b'"diag_result"', 30):
            return "the old console does not answer any more"
        chip.turn(5)
        if chip.out.count(b'"t":"heartbeat"', at) < 2 or chip.starts != 1:
            return "the old heartbeats do not go on"
    return ""


def the_sensor_is_waited_for(joined: Joined) -> List[str]:
    """What is wrong when we read the temperature as before and the sensor never answers."""
    copy = planted("waits for the sensor", joined, WAITS_FOR_THE_SENSOR)
    return restarts.silent_sensor(joined.variant(copy.name, copy / "src/guard.cpp"))
