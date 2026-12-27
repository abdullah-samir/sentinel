// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// How long can our lines hold up the old program? Not to be seen in the emulator, whose clock is
// not real. So here the rule for sending runs against a simulated line: 115200 baud, 86.8 us a
// byte, a chip queue of 128 bytes, one lock, an old program that writes as the real one was seen
// to write (long answers in hundreds of pieces, detections, heartbeats), time turned by the test.
#include "../../src/guard_talk.h"
#include <algorithm>
#include <cmath>
#include "check.h"
using namespace guard;

constexpr double BYTE_US = 1e7 / 115200;
constexpr double FOLLOWS_US = 25000;   // so long the other side may need to change its speed too

struct Line {                          // the chip's side
  double free_at = 0;                  // when the last byte that was written has gone out
  bool line_end = true;                // the last byte was an end of line
  std::string said;
  uint32_t baud = USUAL_BAUD;
  double silent_until = 0;             // after a change of the speed
  int queue = 128;                     // the chip's; more when the driver has one of its own, too
  int cut = 0, early = 0;              // changes with bytes under way; writes into the silence
  double byte_us() const { return 1e7 / baud; }
  // A write returns when its last bytes fit into the queue.
  double write(double now, const char* s, int n) {
    if (std::max(free_at, now) < silent_until) early++;
    free_at = std::max(free_at, now) + n * byte_us();
    said.append(s, static_cast<size_t>(n)); line_end = s[n - 1] == '\n';
    return std::max(now, free_at - queue * byte_us());
  }
  void speed(double now, uint32_t to) {
    if (free_at > now) cut++;
    baud = to;
    silent_until = now + FOLLOWS_US;
  }
};

// The old program wants to write this then. done_by: without us all of its answer is out by then.
struct Piece { double at_us; std::string text; double done_by = 0; };
static Line line; static double now_us;             // our task's clock
static std::vector<Piece> old_side; static size_t next_old;
static double waited_most, waited_all; static long waited_count;
static double old_ready;                            // its last write has returned then
static double held_most;                            // so much later was an answer out
struct Went { double back, out; };                  // a write has returned, its bytes were out
static std::vector<Went> went;                      // of every old write
// From may() on, when it said yes, until give() no old write begins (guard.cpp: enter()).
static bool claimed; static double claim_ended;
static double wire_before, ours_to;                 // the old bytes, and then ours, have gone out

static void old_until(double until) {               // the old program runs, unless it has to wait
  while (next_old < old_side.size() && !claimed) {
    const Piece& p = old_side[next_old];
    const double wants = std::max(p.at_us, old_ready);
    if (wants > until) return;
    // Without us its first byte would go out when it wants, or when its own bytes before it are
    // out. With us it goes out when our line has gone and we have given the line free.
    const double late = std::max(ours_to, claim_ended) - std::max(wants, wire_before);
    waited_most = std::max(waited_most, late);
    waited_all += std::max(0.0, late);
    waited_count++;
    old_ready = line.write(std::max(wants, claim_ended), p.text.data(),
                           static_cast<int>(p.text.size()));
    went.push_back({old_ready, line.free_at});
    if (p.done_by > 0) held_most = std::max(held_most, line.free_at - p.done_by);
    next_old++;
  }
}

struct Port {
  uint32_t now() { return static_cast<uint32_t>(static_cast<uint64_t>(now_us / 1000)); }
  // As the system does it: up to the beginning of the tick, so up to 1 ms less.
  void rest(uint32_t ms) { now_us = (std::floor(now_us / 1000) + ms) * 1000; old_until(now_us); }
  bool take(uint32_t) { old_until(now_us); return true; }     // old writers do not hold the lock
  bool may() {                                      // nobody writes, the last byte ended a line
    claimed = driver && line.line_end && old_ready <= now_us;
    wire_before = line.free_at;
    return claimed;
  }
  int write(const char* s, int n) {
    sent.push_back({now_us, n});
    now_us = line.write(now_us, s, n); ours_to = line.free_at;
    return n;
  }
  void give() {
    if (claimed) claim_ended = now_us;
    claimed = false;
    old_until(now_us);
  }
  bool has(uint32_t baud) { return line.baud == baud; }
  bool still(uint32_t ms) {
    const double end = (std::floor(now_us / 1000) + ms) * 1000;
    now_us = std::max(now_us, std::min(line.free_at, end));
    return line.free_at <= now_us;
  }
  bool speed(uint32_t baud) { line.speed(now_us, baud); return true; }
  bool driver = true;
  struct Sent { double at; int n; };
  static std::vector<Sent> sent;
};
std::vector<Port::Sent> Port::sent;

static void old_program(double seconds, bool busy) {
  old_side.clear(); next_old = 0; old_ready = 0;
  const double end = seconds * 1e6;
  for (double t = 3e5; t < end; t += 5e6) old_side.push_back({t, std::string(160, 'h') + "\r\n"});
  for (double t = 1e6; t < end; t += 60e6 / 45)
    old_side.push_back({t, std::string(210, 'd') + "\r\n"});
  if (busy) for (double t = 2e6; t < seconds * 1e6; t += 3e6) {   // 5.4 KB in 300 pieces
    for (int i = 0; i < 300; i++) old_side.push_back({t + i * 40, std::string(18, 'a')});
    old_side.push_back({t + 300 * 40, "\r\n"});
  }
  std::stable_sort(old_side.begin(), old_side.end(),
      [](const Piece& a, const Piece& b) { return a.at_us < b.at_us; });
}

static void run(const char* name, double seconds, bool busy, int bytes, double from_us = 0) {
  line = Line{}; Port::sent.clear(); Port port; Pace pace{};
  waited_most = waited_all = 0; waited_count = 0; claimed = false;
  claim_ended = wire_before = ours_to = 0;
  now_us = from_us; old_program(seconds, busy);
  for (Piece& p : old_side) p.at_us += from_us;
  std::string ours(static_cast<size_t>(bytes), 'g'); ours.back() = '\n';
  long out = 0, dropped = 0;
  // as much as it is let
  while (now_us < from_us + seconds * 1e6) (say(port, pace, ours.data(), bytes, 2000) ? out
      : dropped)++;
  // In no single second more than the design allows, and nothing of ours inside a line of the old
  // one.
  double worst = 0;
  for (size_t i = 0, k = 0, sum = 0; i < Port::sent.size(); i++) {
    sum += static_cast<size_t>(Port::sent[i].n);
    for (; Port::sent[i].at - Port::sent[k].at >= 1e6; k++)
      sum -= static_cast<size_t>(Port::sent[k].n);
    worst = std::max(worst, static_cast<double>(sum));
  }
  size_t inside = 0;
  for (size_t at = line.said.find('g'); at != std::string::npos;
      at = line.said.find('g', line.said.find('\n', at)))
    if (at && line.said[at - 1] != '\n') inside++;
  printf("  %-34s our lines %5ld, dropped %3ld; "
      "an old write waits at most %5.1f ms, %6.3f ms on average; "
      "our most in one second %4.0f bytes (%.0f %%)\n",
         name, out, dropped, waited_most / 1000, waited_all / waited_count / 1000, worst,
             worst / 115.2);
  CHECK(waited_most <= (bytes + 1) * BYTE_US, "%s: %.0f us", name, waited_most);
  CHECK(worst <= 0.30 * 11520, "%s: %.0f bytes in one second", name, worst);
  CHECK(inside == 0, "%s", name);
  CHECK(out > 0, "%s: nothing went out", name);
  CHECK(next_old + 1 >= old_side.size() || old_side[next_old].at_us + 1e6 > now_us,
      "%s: the old program was held up", name);
}

// an old line without an end, no driver: silence, then the line is dropped
static void refusals() {
  for (int why = 0; why < 2; why++) {
    line = Line{};
    Port port;
    Pace pace{};
    old_side.clear();
    next_old = 0;
    old_ready = 0;
    now_us = 5e6;
    if (why == 0) line.line_end = false; else port.driver = false;
    Port::sent.clear(); const double from = now_us;
    CHECK(!say(port, pace, "guard\n", 6, 2000)); CHECK(Port::sent.empty());
    CHECK(now_us - from >= 1.9e6 && now_us - from < 2.3e6, "%.0f us", now_us - from);
    line.line_end = port.driver = true;
    CHECK(say(port, pace, "guard\n", 6, 2000)); CHECK(Port::sent.size() == 1);
  }
}

// The speed changes again and again beside everything that both say. No byte is under way at the
// change, none comes before the other side has followed, and nobody waits longer than for a line.
static void changes(const char* name, double seconds, bool busy) {
  line = Line{}; Port::sent.clear(); Port port; Pace pace{};
  waited_most = waited_all = 0; waited_count = 0; claimed = false;
  claim_ended = wire_before = ours_to = 0;
  now_us = 0; old_program(seconds, busy);
  std::string ours(LINE_LONGEST, 'g'); ours.back() = '\n';
  char text[LINE_LONGEST + 1];
  long done = 0, not_now = 0;
  while (now_us < seconds * 1e6) {
    for (uint32_t k = roll(4); k--;) say(port, pace, ours.data(), LINE_LONGEST, 2000);
    port.rest(roll(300));
    const uint32_t from = line.baud, to = from == USUAL_BAUD ? FAST_BAUD : USUAL_BAUD;
    const double began = now_us;
    const Turned turned = turn_line(port, pace, text, write_speed(text, to, port.now()), from, to);
    CHECK(turned != Turned::NOT_OURS);
    CHECK((line.baud == to) == (turned == Turned::DONE));
    CHECK(now_us - began <= (TURN_PATIENCE_MS + 48) * 1000.0, "%.0f us", now_us - began);
    (turned == Turned::DONE ? done : not_now)++;
  }
  printf("  %-34s %ld changes, %ld times not now; an old write waits at most %5.1f ms\n",
         name, done, not_now, waited_most / 1000);
  CHECK(done > 100, "%s", name);
  CHECK(!line.cut, "%s: %d changes cut a byte", name, line.cut);
  CHECK(!line.early, "%s: %d writes into the silence", name, line.early);
  CHECK(waited_most <= LINE_LONGEST * BYTE_US, "%s: %.0f us", name, waited_most);
  // Somebody else has set the speed: hands off, and not a word.
  line.baud = 9600;
  const size_t said = Port::sent.size();
  CHECK(turn_line(port, pace, text, 50, USUAL_BAUD, FAST_BAUD) == Turned::NOT_OURS);
  CHECK(Port::sent.size() == said && line.baud == 9600);
}

// The raw waves take nearly all of the faster line. An answer of the old program in forty lines still
// comes in one go: at most one line of ours is before it and none is in between.
static void raw_waves(bool answers) {
  constexpr int BYTES = 378, LINES_OF_IT = 40;
  constexpr double SECONDS = 60, FAST_BYTE_US = 1e7 / FAST_BAUD;
  line = Line{}; line.baud = FAST_BAUD; Port::sent.clear(); Port port; Pace pace{};
  pace.fast = true;
  waited_most = waited_all = held_most = 0; waited_count = 0; claimed = false;
  claim_ended = wire_before = ours_to = 0;
  now_us = 0; old_side.clear(); next_old = 0; old_ready = 0;
  const std::string text = std::string(108, 'a') + "\r\n";
  const double all = static_cast<double>(text.size()) * LINES_OF_IT * FAST_BYTE_US;
  for (double t = 2e5; answers && t < SECONDS * 1e6; t += 3e5 + roll(7000))
    for (int i = 0; i < LINES_OF_IT; i++)
      old_side.push_back({t + i * 1000, text, i + 1 < LINES_OF_IT ? 0 : t + all});
  std::string ours(BYTES, 'g'); ours.back() = '\n';
  size_t seen = 0; uint32_t last_ms = 0;
  while (now_us < SECONDS * 1e6) {                            // as speak() in guard.cpp does it
    const uint32_t ms = port.now();
    if (next_old != seen || old_ready > now_us) { seen = next_old; last_ms = ms; }
    const bool goes = ms - last_ms >= CALM_MS && !pace.wait(ms, true) &&
                      say(port, pace, ours.data(), BYTES, Talk::patience(Say::RAW), true, true);
    port.rest(goes ? 2 : 1);
  }
  const double a_second = static_cast<double>(Port::sent.size()) / SECONDS;
  printf("  raw waves %-24s %5.1f lines a second; an old write waits at most %4.1f ms, an answer of "
         "%.0f ms is out at most %4.1f ms later\n", answers ? "beside long answers" : "alone",
         a_second, waited_most / 1000, all / 1000, held_most / 1000);
  CHECK(waited_most <= (BYTES + 1) * FAST_BYTE_US, "%.0f us", waited_most);
  CHECK(held_most <= (BYTES + 1) * FAST_BYTE_US + 1, "%.0f us", held_most);
  CHECK(a_second > (answers ? 50 : 92) && a_second * BYTES <= FAST_BYTES_PER_S, "%.1f", a_second);
}

// The same with an old program that has given the driver a queue of its own: its writes return at
// once as long as there is room, and the queue goes out behind their back. Raw waves in it would
// take that room. So the same program runs without us first, and no write of it may return, and no
// byte of it may be out, later than by one line of ours.
static void raw_waves_behind_a_queue(int queue) {
  constexpr int BYTES = 378;
  constexpr double SECONDS = 60, FAST_BYTE_US = 1e7 / FAST_BAUD;
  std::vector<Piece> all;
  for (double t = 2e5; t < SECONDS * 1e6; t += 4e4 + roll(120000))
    all.push_back({t, std::string(queue * 3 / 4, 'a') + "\r\n"});
  std::vector<Went> alone;
  for (bool with_us : {false, true}) {
    line = Line{}; line.baud = FAST_BAUD; line.queue = 128 + queue;
    Port::sent.clear(); Port port; Pace pace{};
    pace.fast = true;
    claimed = false; claim_ended = wire_before = ours_to = 0;
    now_us = 0; old_side = all; next_old = 0; old_ready = 0; went.clear();
    const std::string ours = std::string(BYTES - 1, 'g') + "\n";
    size_t seen = 0; uint32_t last_ms = 0;
    while (now_us < SECONDS * 1e6) {
      const uint32_t ms = port.now();
      if (next_old != seen || old_ready > now_us) { seen = next_old; last_ms = ms; }
      if (with_us && ms - last_ms >= CALM_MS && !pace.wait(ms, true))
        say(port, pace, ours.data(), BYTES, Talk::patience(Say::RAW), true, true);
      port.rest(1);
    }
    if (!with_us) alone = went;
  }
  double back = 0, out = 0;
  for (size_t i = 0; i < std::min(went.size(), alone.size()); i++) {
    back = std::max(back, went[i].back - alone[i].back);
    out = std::max(out, went[i].out - alone[i].out);
  }
  const double a_second = static_cast<double>(Port::sent.size()) / SECONDS;
  printf("  raw waves behind a queue of %4d bytes %5.1f lines a second; an old write returns at most "
         "%4.1f ms later, its bytes are out at most %4.1f ms later\n",
         queue, a_second, back / 1000, out / 1000);
  CHECK(alone.size() > 400 && went.size() + 1 >= alone.size());
  CHECK(back <= (BYTES + 1) * FAST_BYTE_US && out <= (BYTES + 1) * FAST_BYTE_US,
        "%.0f and %.0f us", back, out);
  CHECK(a_second > 10, "%.1f", a_second);
}

int main() {
  static_assert(LINE_LONGEST == 480 && BYTES_PER_S == 3000 && COMMAND_LONGEST == 47,
      "the design's numbers");
  run("quiet, longest lines", 120, false, LINE_LONGEST);
  run("busy, longest lines", 120, true, LINE_LONGEST);
  run("busy, short lines", 120, true, 95);
  run("the clock's end (49.7 days)", 60, true, LINE_LONGEST, 4294967296.0 * 1000 - 30e6);
  run("half of it (24.8 days)", 60, true, LINE_LONGEST, 2147483648.0 * 1000 - 30e6);
  refusals();
  raw_waves(false);
  raw_waves(true);
  for (int queue : {256, 1024, 4096}) raw_waves_behind_a_queue(queue);
  changes("the speed changes, quiet", 240, false);
  changes("the speed changes, busy", 240, true);
  return verdict("say");
}
