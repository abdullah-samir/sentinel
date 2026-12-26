// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// What the addition can still tell after a restart that nobody asked for.
//
// On 26 December 2026 the real board stood still for nine seconds, the last watchdog of the chip
// started it again, and not a word was said about it: the system had given up, and then it stopped
// once more before it could print why. Whoever looks for the reason afterwards has nothing.
//
// So it is noted while it happens, in the memory of the chip that a restart leaves alone (a power
// cut does not): the last steps of our task, each one before it begins; and, when the system gives
// up, before anything else, where each core was, who had called it, which task ran there, whether
// it was in one of our two callbacks and who held which lock. After the next start it is told, one
// line. The way of a frame does nothing for it that it did not do before.
//
// Pure logic like guard_talk.h, so that the Pi can test it.
#pragma once
#include "guard_talk.h"

namespace guard {
namespace {

// What our task is about to do. The number of a step may say more: which command, for example.
enum class Step : uint8_t {
  NOTHING, SLEEPS, COMMAND, DRIVER, WAVES_ON, WAVES_OFF, WARMTH, WAITS, WRITES, SPEED, ASIDE, COUNT
};
constexpr const char* STEP_NAMES[] = {"nothing", "sleeps", "command", "driver", "waves on",
                                      "waves off", "warmth", "waits", "writes", "speed", "aside"};
static_assert(sizeof(STEP_NAMES) / sizeof(*STEP_NAMES) == static_cast<int>(Step::COUNT), "names");

constexpr int STEPS = 6, CALLERS = 3, CORES = 2, LOCKS = 3;
constexpr uint32_t TRACE_SURE = 0x54524331;   // else there is only chance in this memory

// Whole words where it can be: this memory is a slow one.
struct Fallen {                               // where one core was when the system gave up
  uint32_t how;                               // 0: it did not; FAULT, or ALARM
  uint32_t cause;                             // the chip's number of a fault; an alarm's: 5 and 6
                                              // core 0 and 1 heard no interrupt for 0.3 s, 7 flash
  uint32_t ms, pc, address;
  uint32_t from[CALLERS];                     // the callers, as the chip keeps them
  uint32_t task[2];                           // the first eight letters of its name
};
enum : uint32_t { FAULT = 1, ALARM = 2 };

struct Life {                                 // from one start to the next
  uint32_t n, ms;                             // steps so far, and when the last one began
  uint32_t step[STEPS];                       // what, its number, the lower half of its time
  uint32_t frame_ms;                          // of the last frame; this and the next two are ...
  uint32_t place;                             // ... noted when a core gives up. IN_...
  uint32_t owner[LOCKS];                      // of our locks: line, ear, words. As the system says it
  Fallen fallen[CORES];
};
enum : uint8_t { IN_FRAME = 1, IN_WAVE = 2 };                 // our parts of the two callbacks
constexpr uint32_t NOBODYS = 0xB33FFFFF, FIRST_CORES = 0xCDCD;              // locks

struct Trace { uint32_t sure, turn; Life life[2]; };          // this life and the one before

// The same step again only moves the time on, so that sleeping does not push out all others.
inline void step(Life& l, Step what, uint32_t number, uint32_t ms) {
  const uint32_t is = static_cast<uint32_t>(what) | (number & 255) << 8;
  const uint32_t last = l.n - 1;
  const bool again = l.n && (l.step[last % STEPS] & 0xffff) == is;
  l.step[(again ? last : l.n) % STEPS] = is | ms << 16;
  l.ms = ms;
  if (!again) l.n = l.n + 1;
}

// A caller as the chip keeps it: the way back, and in the two highest bits how it was called.
inline uint32_t called_at(uint32_t from) { return from ? ((from & 0x3fffffff) | 0x40000000) - 3 : 0; }

GUARD_ONCE inline void write_word(Text& t, uint32_t v) {
  const uint8_t b[4] = {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                        static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
  t.raw('"');
  t.hex(b, 4);
  t.raw('"');
}

// `reset`: the chip's own number of the restart. `khz`: how quick its slow clock is, by which the
// last watchdog counts. With it the time that the board stood still says which watchdog it was: the
// one of a system that has given up waits 10 s, the one of the start program 9 s, both reckoned
// with 136 kHz. Everything in `l` may be chance: nothing of it is believed.
GUARD_ONCE inline int write_trace(char* out, const Life& l, const char* boot, uint32_t reset,
                                  uint32_t khz, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_trace\"");
  t.time("up", up);
  t.word("boot", boot);
  t.put("reset", reset);
  t.put("khz", khz);
  t.put("ms", l.ms);
  t.field("steps");                           // the last one first: what, number, ms before it
  t.raw('[');
  for (uint32_t i = 0; i < STEPS && i < l.n; i++) {
    const uint32_t s = l.step[(l.n - 1 - i) % STEPS], what = s & 255;
    if (i) t.raw(',');
    t.raw("[\"");
    t.raw(what < static_cast<uint32_t>(Step::COUNT) ? STEP_NAMES[what] : "?");
    t.raw("\",");
    t.number(s >> 8 & 255);
    t.raw(',');
    t.number((l.ms - (s >> 16)) & 0xffff);
    t.raw(']');
  }
  t.raw(']');
  bool any = false;
  for (const Fallen& f : l.fallen) any = any || f.how;
  if (any) {
    t.put("frame", l.ms - l.frame_ms < 0x80000000 ? static_cast<int>(l.ms - l.frame_ms)
                                                  : -static_cast<int>(l.frame_ms - l.ms));
    t.put("in", l.place & 3);
    t.field("locks");                         // line, ear, words: -1 nobody has it, else the core
    for (int i = 0; i < LOCKS; i++) {
      t.raw(i ? ',' : '[');
      t.value(l.owner[i] == NOBODYS ? -1 : l.owner[i] == FIRST_CORES ? 0 : 1);
    }
    t.raw(']');
    t.field("fell");                          // core, how, cause, ms after the last step, where, ...
    t.raw('[');                               // ... address, task, callers
    bool more = false;
    for (int core = 0; core < CORES; core++) {
      const Fallen& f = l.fallen[core];
      if (!f.how) continue;
      if (more) t.raw(',');
      more = true;
      t.raw('[');
      const uint32_t numbers[] = {static_cast<uint32_t>(core), f.how & 3, f.cause & 255,
                                  f.ms - l.ms < 0xffff ? f.ms - l.ms : 0xffff};
      for (const uint32_t n : numbers) { t.number(n); t.raw(','); }
      write_word(t, f.pc);
      t.raw(',');
      write_word(t, f.address);
      t.raw(",\"");
      char name[sizeof(f.task)];
      memcpy(name, f.task, sizeof(name));
      for (size_t i = 0; i < sizeof(name) && name[i]; i++)
        t.raw(name[i] > ' ' && name[i] < 127 && name[i] != '"' && name[i] != '\\' ? name[i] : '?');
      t.raw("\",[");
      for (int i = 0; i < CALLERS; i++) {
        if (i) t.raw(',');
        write_word(t, called_at(f.from[i]));
      }
      t.raw("]]");
    }
    t.raw(']');
  }
  return t.end("}");
}

// ------------------------------------------------------------------ the warmth, reckoned here
// The sensor's number in whole degrees, as the system reckons it for the range that it begins with
// (-10 to 80 degrees). Above it Wi-Fi changes the range, and then the same number means 27.88
// degrees more. Nobody can be asked for the range, but no chip cools down so far in the few seconds
// since `last`: that tells it. NO_TEMP for `last`: not known.
inline int sensor_degrees(uint32_t value, int last) {
  const int here = static_cast<int>(value) * 4386 - 205200;   // ten thousandths of a degree
  int there = here;
  if (last != NO_TEMP)
    for (int range = -2; range <= 2; range++) {
      const int then = here + range * 278800, goal = last * 10000;
      const int off = then < goal ? goal - then : then - goal;
      const int before = there < goal ? goal - there : there - goal;
      if (off < before) there = then;
    }
  return there / 10000;
}

}  // namespace
}  // namespace guard
