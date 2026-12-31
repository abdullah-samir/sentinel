// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Why an ear began, what it remembers of its falls, when its Wi-Fi or all of it begins anew: the
// chip's own code (src/book.h), for tests/radio/test_ear_book.py. One line for each test.
#include "../../src/book.h"
#include <functional>
#include <iostream>
#include <vector>
#include "../../../esp-guard/test/host/check.h"
using namespace ear;

static int wrong;
#define SAME(is, wanted) same(#is, __LINE__, static_cast<int64_t>(is), static_cast<int64_t>(wanted))
static void same(const char* what, int line, int64_t is, int64_t wanted) {
  if (is == wanted) return;
  std::cout << "line " << line << ": " << what << " is " << is << ", not " << wanted << "\n";
  wrong++;
}

static void reasons() {
  Life none;
  memset(static_cast<void*>(&none), 0xA7, sizeof(none));      // memory after a power cut
  SAME(none.is_sure(), false);
  SAME(why(Start::POWER, none), POWER);
  SAME(why(Start::OTHER, none), OTHER);
  Life l;
  l.begin();
  SAME(l.is_sure(), true);
  SAME(why(Start::POWER, l), POWER);
  SAME(why(Start::FAULT, l), FELL);
  SAME(why(Start::WATCHDOG, l), HUNG);
  SAME(why(Start::ITSELF, l), OTHER);
  l.fall.how = FELL;                          // it began anew by itself, right after the fall
  SAME(why(Start::ITSELF, l), FELL);
  l.fall.how = HUNG;
  SAME(why(Start::ITSELF, l), HUNG);
  l.fall = {};
  for (int r = 0; r < REASONS; r++) {
    l.planned = static_cast<uint32_t>(r) + 1;
    SAME(why(Start::ITSELF, l), r);
  }
}

// The sector as the flash keeps it: writing can only clear bits.
struct Flash {
  Note notes[NOTES];
  int wiped = 0;
  Flash() { memset(static_cast<void*>(notes), 0xff, sizeof(notes)); }
  void write(int at, const Note& n, size_t bytes = sizeof(Note)) {
    for (size_t k = 0; k < bytes; k++)
      reinterpret_cast<uint8_t*>(&notes[at])[k] &= reinterpret_cast<const uint8_t*>(&n)[k];
  }
  Note begin(uint32_t ear, Reason r, uint8_t slot = 0, uint16_t program = 1, size_t cut = 64) {
    Life l;
    l.begin();
    l.up = 77;
    if (r == FELL || r == HUNG) l.fall = {static_cast<uint32_t>(r), 28, 0x42001234, 0, {}, {}};
    Place p = look_up(notes, ear);
    const Note n = new_line(p.last < 0 ? nullptr : &notes[p.last], ear, r, slot, program, l);
    if (p.next < 0) {
      memset(static_cast<void*>(notes), 0xff, sizeof(notes));
      wiped++;
      p.next = 0;
    }
    write(p.next, n, cut);
    return n;
  }
};
static void book() {
  Flash f;
  for (uint32_t k = 1; k <= 200; k++) SAME(f.begin(7, k % 3 ? FELL : POWER).starts, k);
  SAME(f.wiped, 3);                           // 64 lines each time
  const Place p = look_up(f.notes, 7);
  SAME(f.notes[p.last].fall.pc, 0x42001234);
  SAME(f.notes[p.last].up, 77);
  SAME(f.begin(8, POWER).starts, 1);          // set up anew with another key
  SAME(f.begin(8, POWER).starts, 2);
  SAME(f.begin(8, POWER, 0, 1, 30).starts, 3);                // the power went while it wrote
  SAME(f.begin(8, POWER).starts, 3);
  SAME(f.begin(8, POWER).starts, 4);
  Flash damaged;
  for (int k = 0; k < 4096; k++) reinterpret_cast<uint8_t*>(damaged.notes)[k] = uint8_t(dice());
  SAME(damaged.begin(7, POWER).starts, 1);
  SAME(damaged.wiped, 1);
  SAME(damaged.begin(7, POWER).starts, 2);
}
static void trial() {
  Flash f;
  const uint8_t slot = 1 | ON_TRIAL;
  f.begin(7, HUNG);
  SAME(f.begin(7, NEW_PROGRAM, slot, 2).falls, 0);
  SAME(f.begin(7, FELL, slot, 2).falls, 1);
  SAME(f.begin(7, POWER, slot, 2).falls, 1);                  // a power cut is no fall
  SAME(f.begin(7, HUNG, slot, 2).falls, 2);
  SAME(f.begin(7, FELL, slot, 2).falls, FALLS_ALLOWED);       // now it has to go
  SAME(f.begin(7, NEW_PROGRAM, 0, 1).falls, 0);
  SAME(f.begin(7, NEW_PROGRAM, slot, 3).falls, 0);            // the next one begins with none
  SAME(f.begin(7, FELL, slot, 3).falls, 1);
}

static void watch() {
  using Do = Watch::Do;
  for (uint32_t begin : {0u, 0xffffff00u}) {  // the clock of milliseconds begins again meanwhile
    Watch w;
    uint32_t alone = 0, now = begin, heard = begin;
    auto run = [&](uint32_t ms, bool can, bool hears) {
      int what = 0;
      for (uint32_t k = 0; k < ms; k += 10) {
        now += 10;
        if (hears) heard = now + 1;           // a word that came after `now` was read
        const Do d = w.look(now, can, heard, alone);
        if (d != Do::NOTHING) what = what * 10 + static_cast<int>(d);
      }
      return what;
    };
    const int anew = static_cast<int>(Do::WIFI_ANEW), restart = static_cast<int>(Do::RESTART);
    SAME(run(60000, true, true), 0);
    SAME(run(2900, true, false), 0);
    SAME(run(1000, true, true), 0);
    SAME(run(3100, true, false), anew);       // three seconds without a word
    SAME(run(5000, false, false), 0);         // the Wi-Fi connects again ...
    SAME(run(600000, true, true), 0);         // ... and that has helped
    SAME(alone, 0);
    SAME(run(100000, false, false), 0);       // no access point: that is no silence
    SAME(run(2900, true, false), 0);          // just connected: it gets its three seconds, too
    SAME(run(200, true, false), anew);
    SAME(run(9700, true, false), 0);
    SAME(run(300, true, false), restart);
    SAME(alone, 1);
  }
  uint32_t before = 0;                        // it gets rarer, but never ends
  for (uint32_t alone = 0; alone < 40; alone++) {
    SAME(Watch::patience(alone) >= before, true);
    before = Watch::patience(alone);
  }
  SAME(Watch::patience(0), 10000);
  SAME(before, 300000);
  Watch w;                                    // all is well for five minutes: forgotten
  uint32_t alone = 4;
  for (uint32_t t = 0; t <= Watch::LONGEST_MS + 5000; t += 50) w.look(t, true, t, alone);
  SAME(alone, 0);
}

int main(int, char** args) {
  const std::vector<std::pair<std::string, std::function<void()>>> all = {
      {"reasons", reasons}, {"book", book}, {"trial", trial}, {"watch", watch}};
  for (const auto& [name, test] : all) if (name == args[1]) { test(); return wrong != 0; }
  return 2;
}
