// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// What the addition says about its own time, and the temperature: the numbers by which the kit
// judges whether the board has enough time for both programs. A wrong one would be a way to look
// away, so every number here is also worked out in another way.
#include "../../src/guard_talk.h"
#include <algorithm>
#include "check.h"
using namespace guard;

static char out[LINE_LONGEST + 1];
static std::string said(const Times& t, uint32_t cycles, bool on = true, int temp = NO_TEMP) {
  Status s{}; s.on = on; s.idle = -1; s.temp = temp; s.took = t; s.cycles = cycles;
  return std::string(out, static_cast<size_t>(write_status(out, s)));
}
static long field(const std::string& text, const char* name) {
  const std::string key = std::string("\"") + name + "\":"; const size_t at = text.find(key);
  return at == std::string::npos ? -9999 : atol(text.c_str() + at + key.size());
}

static void the_numbers_are_right() {
  for (uint32_t cycles : {80u, 160u, 240u}) for (int round = 0; round < 300; round++) {
    Stopwatch watch{}; watch.slow_from = SLOW_US * cycles; watch.turn = dice();
    const uint32_t frames = roll(400); double sum = 0; uint32_t longest = 0, slow = 0;
    for (uint32_t i = 0; i < frames; i++) {
      const uint32_t took = roll(10) ? roll(6 * cycles) : roll(90 * cycles);
      watch.took(took); sum += took; longest = std::max(longest, took);
      slow += took >= 40 * cycles;
    }
    const std::string text = said(watch.since_report(), cycles);
    CHECK(field(text, "looked") == static_cast<long>(frames), "%s", text.c_str());
    CHECK(field(text, "slow") == static_cast<long>(slow), "%s", text.c_str());
    CHECK(field(text, "cb") == static_cast<long>((longest + cycles - 1) / cycles));
    if (!frames) { CHECK(field(text, "avg") == -9999, "%s", text.c_str()); continue; }
    const double tenths = sum / frames / cycles * 10;
    CHECK(field(text, "avg") >= tenths - .51 && field(text, "avg") <= tenths + .51, "%f %s",
        tenths, text.c_str());
  }
}

// Exactly 40 microseconds are slow, one cycle less is not. A report begins anew.
static void every_report_begins_anew() {
  Stopwatch watch{}; watch.slow_from = SLOW_US * 240; watch.turn = 7;
  watch.took(40 * 240 - 1); CHECK(watch.since_report().slow == 0);
  watch.took(40 * 240); CHECK(watch.since_report().slow == 1 && watch.since_report().looked == 2);
  watch.turn = 8;
  const Times none = watch.since_report();
  CHECK(!none.looked && !none.slow && !none.longest && !none.sum, "before the first frame");
  watch.took(480);
  const Times one = watch.since_report();
  CHECK(one.looked == 1 && one.slow == 0 && one.longest == 480 && one.sum == 480);
}

// Hours without a report (nobody could say one): the sum must not run over and make a slow board
// look quick. From nine seconds of work on it stands still, and so does what it is divided by.
static void hours_without_a_report() {
  Stopwatch watch{}; watch.slow_from = SLOW_US * 240; watch.turn = 1;
  for (int i = 0; i < 3000000; i++) watch.took(50 * 240);
  const std::string text = said(watch.since_report(), 240);
  CHECK(field(text, "avg") == 500 && field(text, "slow") == field(text, "looked") &&
      field(text, "looked") > 170000, "%s", text.c_str());
}

static void while_off_there_is_no_time() {
  const std::string text = said({1, 2, 3, 4, 5}, 240, false, 53);
  for (const char* name : {"cb", "avg", "slow", "looked"}) CHECK(field(text, name) == -9999);
  CHECK(field(text, "temp") == 53, "%s", text.c_str());
}

// The system's driver says reading - correction / 10, as a fraction; this is the same, rounded.
static void the_temperature() {
  for (int raw = -60; raw <= 140; raw++) for (int tenths = -255; tenths <= 255; tenths++) {
    const double right = raw - tenths / 10.0; const int got = chip_degrees(raw, tenths);
    if (right < -40.5 || right > 125.5) CHECK(got == NO_TEMP, "%d %d", raw, tenths);
    else if (right > -40.4 && right < 125.4) CHECK(got >= right - .501 && got <= right + .501,
        "%d for %f", got, right);
  }
  CHECK(field(said({}, 240, true), "temp") == -9999);
  CHECK(field(said({}, 240, true, -12), "temp") == -12);
  CHECK(field(said({}, 240, true, 0), "temp") == 0);
  Counts none{};
  std::string text(out, static_cast<size_t>(write_count(out, none, none, 5000, 6, 9, 7, 61)));
  CHECK(field(text, "temp") == 61, "%s", text.c_str());
  text.assign(out, static_cast<size_t>(write_count(out, none, none, 5000, 6, 9)));
  CHECK(field(text, "temp") == -9999, "%s", text.c_str());
}

// Every line fits, whatever stands in it.
static void the_longest_ones_fit() {
  const uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0}; const uint32_t most = UINT32_MAX;
  Status s{}; s.on = s.motion = s.csi = s.wide = s.trial = true; s.ch = 14; s.up = UINT64_MAX;
  s.seen = s.lost = s.late = s.free = s.stack = most; s.took = {most, most, most, 1, most};
  s.cycles = 1; s.idle = 100; s.temp = -40; s.track = mac; s.why = "crashed"; s.boot = "watchdog";
  int n = write_status(out, s);
  CHECK(n > 0 && n <= LINE_LONGEST, "%d", n);
  Counts big, none{};
  memset(&big, 255, sizeof big);
  n = write_count(out, big, none, most, 14, UINT64_MAX, 7, -40);
  CHECK(n > 0 && n <= LINE_LONGEST, "%d", n);
  n = write_live(out, {most, most, most, most, most}, {}, most, UINT64_MAX);
  CHECK(n > 0 && n <= 140, "%d", n);
}

int main() {
  the_numbers_are_right();
  every_report_begins_anew();
  hours_without_a_report();
  while_off_there_is_no_time();
  the_temperature();
  the_longest_ones_fit();
  return verdict("times");
}
