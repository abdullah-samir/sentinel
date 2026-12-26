// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Who gets a place in the tables, and how many beacons must have been sent. Scenes: a lecture
// hall, floods of invented addresses, twins and forged clocks, clocks that begin again.
// (From the scenes of the builder of the addition.)
#include "../../src/guard_radio.h"
#include <math.h>
#include "check.h"
using namespace guard;

static Radio radio;

static double chance() { return std::uniform_real_distribution<>(0, 1)(dice); }
static void hear(int kind, const Bytes& f, double ms, int rssi = -50) {
  const uint64_t us = static_cast<uint64_t>(ms * 1000);
  radio.frame(kind, {f.data(), static_cast<uint32_t>(us / 1000), static_cast<uint32_t>(us),
                     static_cast<uint16_t>(f.size()), static_cast<int8_t>(rssi), 6});
}
static int place_of(uint32_t device) {
  const Mac m(device);
  for (int i = 0; i < STATION_PLACES; i++) if (radio.skey[i]
      && same(radio.st[i].v.mac, m.b)) return i;
  return -1;
}
static bool settled(uint32_t device) {
  const int i = place_of(device);
  return i >= 0 && i < STATIONS;
}

// ---------------------------------------------------------------- beacons
struct Sky { const char* name; double lost; bool restart, twin, forged; double from; };

static void beacons(const Sky& s) {
  // The access point's clock runs 25 millionths too fast, and a busy channel makes beacons late.
  constexpr double FAST = 1 + 25e-6, STEP_MS = 102.4;
  radio.clear(dice());
  const double first = s.from + 6000;
  double shift = 9.9e12 + 34567, end = s.from + 15000, sent = 0, heard = 0, wanted_all = 0,
      told_all = 0;
  Window window{}; int more_than_wanted = 0, windows = 0;
  for (int k = 0; k < 20000; k++) {
    const double at = first + k * STEP_MS / FAST, late = chance() < .9 ? chance() * 1.5
        : chance() * 18;
    if (s.restart && k == 9000) shift = -(at * 1000);
    for (; at + late > end; end += 10000) {
      Point p; uint32_t n = 0, want = 0; const int i = radio.point_of(Mac(1).b);
      if (i < 0 || !radio.ap[i].copy(p)) continue;
      if (!wanted(p, window, static_cast<uint32_t>(static_cast<uint64_t>(end)), 10000, 0, n,
          want)) continue;
      wanted_all += want; told_all += n; windows++; more_than_wanted += n > want;
    }
    const double bend = shift < 0 ? 0 : fmod(first * 1000 + shift, STEP_MS * 1000);
    const uint64_t clock = static_cast<uint64_t>((at + late) * 1000 * FAST + shift - bend);
    sent++;
    if (chance() >= s.lost) {
      heard++;
      hear(0, beacon(1, clock, k & 4095), at + late + chance() * 3, -55);
    }
    if (s.forged && k % 97 == 0) hear(0, beacon(1, 5, k & 4095, k % 2 ? 20 : 0), at + 60, -40);
    if (s.twin && k > 5000 && k < 6000)
      hear(0, beacon(1, 777000000ull + static_cast<uint64_t>(at * 1000), k & 4095), at + 40, -40); 
  }
  const double is = heard / sent, told = told_all / wanted_all;
  const int jumps = radio.ap[radio.point_of(Mac(1).b)].v.jumps;
  printf("  beacons, %-26s heard %.4f, told %.4f; more than wanted in %d of %d windows, %d jumps\n",
      s.name, is, told, more_than_wanted, windows, jumps);
  if (s.twin) CHECK(more_than_wanted >= 9 && jumps > 1000, "%s", s.name);
  else if (s.forged) CHECK(fabs(told - is) < .02, "%s", s.name);
  else CHECK(fabs(told - is) < .004 && !more_than_wanted && jumps == (s.restart ? 1 : 0), "%s",
      s.name);
}

// ---------------------------------------------------------------- places
static void flood(const char* what, bool own) {   // 2,000 invented senders a second for two minutes
  constexpr uint32_t REAL = 30, INVENTED = 1u << 20;
  radio.clear(dice());
  if (own) radio.name_own(Mac(1).b);
  double t = 1000;
  for (; t < 60000; t += 25)
    for (uint32_t d = 1; d <= REAL; d++)
      if (chance() < .05) hear(2, data_frame(100 + d, 1, true), t);
  for (uint32_t fake = INVENTED; t < 180000; t += .5, fake++) {
    const std::string w = what;
    if (w == "searches") hear(0, mgmt(4, UINT32_MAX, fake, UINT32_MAX, 1), t);
    if (w == "access points") hear(0, beacon(fake, static_cast<uint64_t>(t * 1000), 1), t);
    if (w == "disconnects") hear(0, mgmt(12, UINT32_MAX, fake, fake, static_cast<int>(fake)), t);
    if (w == "to our own") for (int i = 0; i < 3; i++) hear(2, data_frame(fake, 1, true), t);
    if (w == "from our own") for (int i = 0; i < 3; i++) hear(2, data_frame(fake, 1, false), t);
    // the real ones, 60 frames a second together
    if (chance() < .03) hear(2, data_frame(101 + roll(REAL), 1, true), t);
  }
  int kept = 0;
  for (uint32_t d = 1; d <= REAL; d++) kept += settled(100 + d);
  CHECK(kept == static_cast<int>(REAL), "flood of %s: %d devices kept", what, kept);
  // The roster's "more" counts devices. A flood of access points shows in the counts of frames.
  const std::string w = what;
  if (w == "access points" || w == "disconnects") return;
  CHECK(left_out(radio) > 1000, "%s: it does not say how many had no place", what);
}
// 400 phones of six foreign networks, 20 own devices that say little
static void lecture_hall(bool own) {
  radio.clear(dice());
  if (own) radio.name_own(Mac(1).b);
  int there = 0, looks = 0; double more = 0;
  for (double t = 1000; t < 900000; t += 2) {
    if (chance() < .6) {
      const uint32_t p = roll(400);
      hear(2, data_frame(5000 + p, 50 + p % 6, true), t, -70);
    }
    for (uint32_t d = 0; d < 20; d++) {
      if (chance() >= 2.0 / 30000) continue;
      for (int k = 0; k < 3; k++) hear(2, data_frame(100 + d, 1, true), t + k);
    }
    if (t < 300000 || fmod(t, 30000) >= 2) continue;
    looks++; more += left_out(radio);
    for (uint32_t d = 0; d < 20; d++) there += place_of(100 + d) >= 0;
  }
  const double kept = static_cast<double>(there) / looks; more /= looks;
  printf("  lecture hall%s: %.1f of 20 quiet own devices in the table; ",
      own ? ", own network named" : "", kept);
  printf("told as without a place: %.0f\n", more);
  CHECK(kept > (own ? 19.8 : 15)); CHECK(more > 300 && more < 500);
}
static void own_network_named_later() {
  radio.clear(dice());
  for (uint32_t d = 0; d < 5; d++) for (int k = 0; k < 4; k++)
    hear(2, data_frame(100 + d, 1 + d % 2, true), 1000 + d * 10 + k); 
  auto own = [](uint32_t d) { return (radio.st[place_of(100 + d)].v.flags & OWN) != 0; };
  radio.name_own(Mac(1).b);
  for (uint32_t d = 0; d < 5; d++) CHECK(own(d) == (d % 2 == 0));
  // the fifth one pushes out the first one
  for (uint32_t a = 2; a < 6; a++) radio.name_own(Mac(a).b);
  CHECK(radio.owns == 4 && !radio.mine(Mac(1).b));
  for (uint32_t d = 0; d < 5; d++) CHECK(own(d) == (d % 2 == 1));
}

// ---------------------------------------------------------------- time
static void long_silence() {
  radio.clear(dice());
  hear(2, data_frame(555, 1, true), 1000);
  for (double t = 2000; t < 700000; t += 20) hear(2, data_frame(100, 1, true), t);
  CHECK(place_of(555) < 0, "silent for 11 minutes and still there");
  // One disconnect frame, then 25 days with three beacons a minute: gone when its age can no
  // longer be told. (In so quiet an air one round through all places takes 13 hours.)
  radio.clear(dice());
  hear(0, beacon(1, 1, 1), 500); hear(0, mgmt(12, UINT32_MAX, 1, 1, 5), 1000);
  auto kept = [] {
    int n = 0;
    for (auto& k : radio.kick) n += k.v.len != 0;
    for (auto& k : radio.beacon) n += k.v.len != 0;
    return n;
  };
  CHECK(kept() == 2, "%d", kept());
  for (double t = 2000; t < 2210e6; t += 50000) for (int k = 0; k < 3; k++)
    hear(0, beacon(1, static_cast<uint64_t>(t * 1000), k), t + k); 
  CHECK(kept() == 0, "%d frames of 25 days ago", kept());
  // The radio's clock (microseconds) begins again after 71 minutes.
  radio.clear(dice());
  for (double minute : {0., 40., 75.}) hear(1, control(11, 1, 100, 500, 16), 1000 + minute * 60000);
  CHECK(radio.c.nav_us == 1500, "%u", radio.c.nav_us);
}
static void bursts() {
  radio.clear(dice()); double t = 1000;
  for (int i = 0; i < 4; i++) hear(0, mgmt(12, UINT32_MAX, 1, 1, i), t += 100);
  CHECK(radio.bursts == 0);
  Bytes again = mgmt(12, UINT32_MAX, 1, 1, 3); again[1] |= 8;
  for (int i = 0; i < 30; i++) hear(0, again, t += 5);
  CHECK(radio.bursts == 0, "repeats are no burst");
  hear(0, mgmt(12, UINT32_MAX, 1, 1, 9), t += 100);
  CHECK(radio.bursts == 1);
}

int main() {
  for (const Sky& s
      : {Sky{"all heard", 0, false, false, false, 0}, Sky{"5 % lost", .05, false, false, false, 0},
       Sky{"40 % lost", .4, false, false, false, 0}, Sky{"a restart", .05, true, false, false, 0},
       Sky{"a twin", .05, false, true, false, 0}, Sky{"forged clocks", .05, false, false, true, 0},
       Sky{"across 24.8 days", .05, false, false, false, 2147483648.0 - 600000},
       Sky{"across 49.7 days", .05, false, false, false, 4294967296.0 - 600000}}) beacons(s);
  for (bool own : {false, true}) {
    for (const char* what
        : {"searches", "access points", "disconnects", "to our own", "from our own"}) flood(what,
        own);
    lecture_hall(own);
  }
  own_network_named_later(); long_silence(); bursts();
  return verdict("tables");
}
