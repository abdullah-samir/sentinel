// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Hours of listening and talking: the real order of the lines on a line that sometimes refuses
// one. Every frame must be told once, also when lines get lost, the limits of the design must hold,
// and nothing may ever stop. (From the tests of the builder of the addition.)
#include "../../src/guard_talk.h"
#include <math.h>
#include <algorithm>
#include <map>
#include "check.h"
using namespace guard;

static Radio radio; static Talk talk; static char out[LINE_LONGEST + 1];
static Crowd crowd; static Everybody all; static Shape shapes[320]; static Sample raws[96];
static std::string text;                                  // the line that is being looked at

struct Life {
  const char* name;
  double hours = 1;
  double from = 10000;
  double lost = 0;
  uint32_t devices = 12, points = 3;
  double rate = 60;
  bool track = false, motion = false, storm = false, deaf = false, moves = false, quick = false;
  bool waves = false, fast = false;                       // of everybody; on the faster line
};
struct Totals {
  long lines[12] = {}, bytes = 0, lost = 0, mgmt = 0, data = 0, worst = 0;
  long moving = 0, longest = 0;                           // frames in the live lines; widest one
  long usual = 0, worst_usual = 0;                        // bytes without the extra lines
  std::map<std::string, long> told;
};

static double chance() { return std::uniform_real_distribution<>(0, 1)(dice); }
static uint32_t ms_of(double t) { return static_cast<uint32_t>(static_cast<uint64_t>(t)); }
static long field(const char* name, size_t from = 0) {
  const std::string key = std::string("\"") + name + "\":"; const size_t at = text.find(key, from);
  return at == std::string::npos ? -1 : atol(text.c_str() + at + key.size());
}
static std::string address(uint32_t n) {
  char s[20]; const Mac m(n);
  snprintf(s, sizeof s, "%02X:%02X:%02X:%02X:%02X:%02X", m.b[0], m.b[1], m.b[2], m.b[3], m.b[4],
      m.b[5]);
  return s;
}

static Totals live(const Life& l) {
  Totals t;
  double now = l.from, next_frame = now, next_beacon = now, wave_at = now, last_line = now;
  const double end = now + l.hours * 3600000;
  radio.clear(dice()); talk = Talk{}; talk.begin(radio, ms_of(now)); radio.name_own(Mac(1).b);
  if (l.track) {
    put_mac(radio.follow.mac, 100);
    radio.follow.on = 1;
    talk.follow(radio, ms_of(now));
  }
  if (l.motion) { put_mac(radio.wave_from, 1); radio.wave_on = 1; talk.waves(radio, ms_of(now)); }
  if (l.quick) talk.quick(radio, ms_of(now));
  double asked = now;
  Pace pace;
  radio.crowd = l.waves ? &crowd : nullptr;
  if (l.waves) {
    crowd.begin(ms_of(now));
    all.begin(&crowd, shapes, 320, raws, 96, ms_of(now));
    talk.all = &all;
    talk.quick_line = pace.fast = l.fast;
    talk.calm = true;
  }
  int number = 0, channel = 6;
  uint32_t slot = 0, half = 0;
  long mgmt_there = 0, data_there = 0;
  std::map<std::string, long> sent;
  std::vector<std::pair<double, int>> lately;
  auto hear = [&](int kind, const Bytes& f, double at, uint32_t by) {
    const uint32_t ms = ms_of(at), us = ms * 1000 + slot++ % 1000;
    int8_t iq[128];
    for (int i = 0; i < 128; i++) iq[i] = static_cast<int8_t>(30 + i % 7 + roll(3));
    if (l.waves && kind == 2) crowd.wave(us, -55, iq, 128, true);
    radio.frame(kind,
        {f.data(), ms, us, static_cast<uint16_t>(f.size()), -55, static_cast<uint8_t>(channel), 9});
    (kind ? data_there : mgmt_there)++; sent[address(by)]++;
  };
  while (now < end) {
    // seven minutes of ten
    const bool hearing = !l.deaf || fmod(now - l.from, 600000) < 420000;
    if (l.moves && now - l.from > 1800000) channel = 11;
    // in order of time, as the driver hands them over
    while (std::min(next_beacon, next_frame) <= now) {
      if (next_beacon <= next_frame) {
        for (uint32_t a = 1 + half; hearing && a <= l.points; a += 2)
          if (chance() < .95) {
            const uint64_t clock = static_cast<uint64_t>(next_beacon * 1000);
            const Bytes f = beacon(a, clock, ++number & 4095, 100, "Lab-WiFi", false, channel);
            hear(0, f, next_beacon, a);
          }
        // half of them each time: at most 8 frames a millisecond are looked at
        next_beacon += 51.2; half = 1 - half;
        continue;
      }
      const uint32_t d = 100 + roll(l.devices);
      if (hearing) hear(2, data_frame(d, 1 + d % l.points, true), next_frame, d);
      if (hearing && l.storm && chance() < .3)
        hear(0, mgmt(12, 7 + roll(3), 1, 1, ++number & 4095), next_frame, 1);
      next_frame += 1 - log(1 - chance()) * 1000 / l.rate;
    }
    const uint32_t ms = ms_of(now);
    if (l.motion && hearing && now - wave_at >= 50) {
      wave_at = now;
      int8_t iq[128];
      for (int i = 0; i < 128; i++) iq[i] = static_cast<int8_t>(30 + i % 7);
      const Bytes f = data_frame(100, 1, false);
      radio.waves_in(f.data(), static_cast<int>(f.size()) + 4, 1, -50, ms, iq, 128, true);
    }
    if (l.motion) talk.moving.gather(radio);
    if (l.waves) all.gather(ms, static_cast<uint64_t>(now), l.fast);
    talk.listen(radio, ms, hearing, static_cast<uint8_t>(channel), 7);
    if (l.quick && now - asked >= 8000) { talk.quick(radio, ms); asked = now; }
    const uint32_t most = l.waves ? 10 : 50;
    double sleep = talk.rest(ms, most);
    const Say extra = !pace.may(ms) && pace.may(ms, true) ? talk.extra(radio, ms) : Say::NOTHING;
    if (!pace.may(ms) && extra == Say::NOTHING)               // as speak() in guard.cpp
      sleep = std::min(most, pace.may(ms, true) || !l.fast ? pace.wait(ms) : pace.wait(ms, true));
    else {
      const int n = talk.next(radio, ms, static_cast<uint64_t>(now), false, out, extra);
      if (talk.what != Say::NOTHING) {
        sleep = 1; last_line = now;
        CHECK(n > 0 && n <= LINE_LONGEST && out[n - 1] == '\n', "%s: a line of %d bytes", l.name,
            n);
        text.assign(out, static_cast<size_t>(std::max(n, 0)));
        if (chance() < l.lost) {
          t.lost++;
          now += Talk::patience(talk.what);
          talk.failed(radio, ms);
        } else {
          const bool more = talk.is_extra();
          pace.sent(ms, n, more);
          talk.went(radio, ms, 7);
          t.lines[static_cast<int>(talk.what)]++;
          t.bytes += n;
          t.usual += more ? 0 : n;
          lately.push_back({now, more ? -n : n}); long second = 0, usual = 0;
          for (size_t i = lately.size(); i-- && now - lately[i].first < 1000;) {
            second += abs(lately[i].second);
            usual += std::max(0, lately[i].second);
          }
          t.worst = std::max(t.worst, second);
          t.worst_usual = std::max(t.worst_usual, usual);
          if (talk.what == Say::COUNT) {
            t.mgmt += field("mgmt");
            t.data += field("data");
            CHECK(field("ms") >= 5000 && (field("ms") < 12000 || l.lost > .1), "%s: %ld ms", l.name,
                field("ms"));
          }
          if (talk.what == Say::LIVE) {
            t.moving += field("m") + field("d");
            t.longest = std::max(t.longest, field("ms"));
            CHECK(n <= 100, "%s: a live line of %d bytes", l.name, n);
          }
          size_t at = talk.what == Say::ROSTER ? text.find("{\"mac\"") : std::string::npos;
          for (; at != std::string::npos; at = text.find("{\"mac\"", at + 1))
            t.told[text.substr(at + 8, 17)] += field("n", at);
          // the write returns when the last 128 bytes are in the chip
          now += n * .0868 * .73 / (l.fast ? 4 : 1);
        }
      }
    }
    if (hearing && now - last_line >= (l.moves ? 11000 : 6000)) {
      CHECK(false, "%s: silent for too long", l.name);
      last_line = now;
    }
    if (!hearing) last_line = now;
    now += sleep;
  }
  CHECK(radio.c.shed == 0 && radio.c.mgmt == mgmt_there && radio.c.data == data_there, "%s",
      l.name);
  if (l.quick && !l.deaf) CHECK(t.moving <= mgmt_there + data_there &&
      mgmt_there + data_there - t.moving < l.rate + 60, "%s: %ld of %ld", l.name, t.moving,
      mgmt_there + data_there);
  // What was told, and what cannot have been told yet, is what was there.
  if (!l.moves) {
    CHECK(t.mgmt <= mgmt_there && mgmt_there - t.mgmt < 60 * (l.points * 10 + l.rate),
        "%s: %ld of %ld", l.name, t.mgmt, mgmt_there);
    CHECK(t.data <= data_there && data_there - t.data < 60 * l.rate + 50, "%s: %ld of %ld", l.name,
        t.data, data_there);
  }
  for (auto& s : sent) CHECK(t.told[s.first] <= s.second
      && s.second - t.told[s.first] < (l.lost > .1 ? 6 : 1.5) * 40 * (l.rate / 2 + 12),
      "%s: %s: %ld of %ld", l.name, s.first.c_str(), t.told[s.first], s.second);
  return t;
}

// The three lines about everybody's waves come as often as they should, and the others still do.
static void everybodys(const Life& l, const Totals& t) {
  const double seconds = l.hours * 3600;
  auto each = [&](const Totals& of, Say s) {
    return static_cast<double>(of.lines[static_cast<int>(s)]) / seconds;
  };
  Life calm = l; calm.waves = false;
  const Totals before = live(calm);
  printf("    lines %.2f a second, who %.2f, raw lines %.1f; %.0f bytes a second without extra ones\n",
      each(t, Say::LINES), each(t, Say::WHO), each(t, Say::RAW),
      static_cast<double>(t.usual) / seconds);
  printf("    the others, with and without: count %.3f %.3f, beacons %.3f %.3f, proof %.3f %.3f, "
      "roster %.3f %.3f, live %.2f %.2f\n", each(t, Say::COUNT), each(before, Say::COUNT),
      each(t, Say::BEACONS), each(before, Say::BEACONS), each(t, Say::PROOF),
      each(before, Say::PROOF), each(t, Say::ROSTER), each(before, Say::ROSTER),
      each(t, Say::LIVE), each(before, Say::LIVE));
  CHECK(each(t, Say::LINES) > (l.fast ? 3.5 : 2.9) && each(t, Say::WHO) >= .099, "%s", l.name);
  // On the usual line they take the place of others when very much is going on: most of all of the
  // live lines, which come last. On the faster one the others have as much room as without them.
  for (Say s : {Say::COUNT, Say::BEACONS, Say::PROOF, Say::ROSTER})
    CHECK(each(t, s) >= each(before, s) * .95 - .001, "%s: kind %d", l.name, static_cast<int>(s));
  for (Say s : {Say::TRACK, Say::MOTION})
    CHECK(each(t, s) >= each(before, s) * (l.fast ? .97 : .7), "%s: kind %d, %.2f of %.2f", l.name,
          static_cast<int>(s), each(t, s), each(before, s));
  if (l.fast && l.quick) CHECK(each(t, Say::LIVE) >= each(before, Say::LIVE) * .7, "%s", l.name);
  CHECK(l.fast ? each(t, Say::RAW) > l.rate / 2 * .8 || each(t, Say::RAW) > 80
               : !each(t, Say::RAW), "%s", l.name);
}

static void look_at(const Life& l) {
  const Totals t = live(l); const double seconds = l.hours * 3600;
  auto count = [&](Say s) { return t.lines[static_cast<int>(s)]; };
  printf("  %-40s %4.0f bytes a second, at most %4ld in one; %ld lines lost\n", l.name,
      static_cast<double>(t.bytes) / seconds, t.worst, t.lost);
  CHECK(t.worst_usual <= 3360 + LINE_LONGEST, "%s", l.name);
  CHECK(t.worst <= (l.fast ? FAST_BYTES_PER_S + 1000 : 3360) + LINE_LONGEST, "%s", l.name);
  if (!l.lost
      && !l.deaf
      && !l.moves
      && !(l.waves && l.storm))
    CHECK(labs(count(Say::COUNT) - lround(seconds / 5)) <= seconds / 5 * .02 + 2,
      "%s", l.name);
  if (l.motion && !l.lost) CHECK(count(Say::MOTION) > seconds * 4 * .7, "%s", l.name);
  if (l.track && !l.lost) CHECK(count(Say::TRACK) > seconds * .95, "%s", l.name);
  if (l.storm) CHECK(count(Say::PROOF) >= l.hours * 55 * 8 * (1 - l.lost * 3), "%s", l.name);
  else CHECK(count(Say::PROOF) == 0, "%s", l.name);
  if (l.waves) { everybodys(l, t); return; }
  CHECK(!count(Say::WHO) && !count(Say::LINES) && !count(Say::RAW), "%s", l.name);
  if (!l.quick) { CHECK(count(Say::LIVE) == 0, "%s", l.name); return; }
  // Ten a second, and nobody else has fewer lines for it.
  Life calm = l; calm.quick = false;
  const Totals before = live(calm);
  printf("    live lines: %.1f a second, the longest over %ld ms\n",
      static_cast<double>(count(Say::LIVE)) / seconds, t.longest);
  CHECK(static_cast<double>(count(Say::LIVE)) > seconds * (l.lost || l.storm ? 6 : 9.3), "%s",
      l.name);
  // A line that cannot go out blocks everybody for up to two seconds, twice in a row now and then.
  CHECK(t.longest < 1000 + (l.lost ? 4000 : 0), "%s: %ld ms", l.name, t.longest);
  for (Say s : {Say::TRACK, Say::MOTION, Say::COUNT, Say::BEACONS, Say::PROOF, Say::ROSTER})
    CHECK(count(s) >= before.lines[static_cast<int>(s)] * (l.lost ? .8 : .95) - 3,
        "%s: kind %d %ld times, without the live lines %ld", l.name, static_cast<int>(s), count(s),
        before.lines[static_cast<int>(s)]);
}

// ---- who is told in which place ----
static uint32_t clock_ms;
static void hear(const Bytes& f) {
  clock_ms++;
  const int kind = f[0] >> 2 & 3;
  radio.frame(kind, {at_edge(f), clock_ms, clock_ms * 1000, static_cast<uint16_t>(f.size()), -60,
      6});
}

// `guard quick` is over after 20 seconds, goes on when it is said again, ends with `guard on`,
// and a board that does not hear says nothing instead of 0.
static void a_picture_that_moves() {
  radio.clear(1); talk = Talk{}; talk.begin(radio, 1000);
  auto lines = [](uint32_t from, uint32_t to, bool hearing) {
    int n = 0;
    for (uint32_t ms = from; ms < to; ms += 10) {
      talk.listen(radio, ms, hearing, 6, 7);
      text.assign(out, static_cast<size_t>(talk.next(radio, ms, ms, false, out)));
      if (talk.what == Say::NOTHING) continue;
      if (talk.what == Say::LIVE) {
        n++;
        CHECK(field("ms") >= 100 && field("ms") <= 130 && field("m") == 0 && field("d") == 0 && field("c") == 0
            && field("b") == 0 && text.find("\"k\"") == std::string::npos, "%s", text.c_str());
      }
      talk.went(radio, ms, 7);
    }
    return n;
  };
  CHECK(lines(1000, 6000, true) == 0);
  talk.quick(radio, 6000);
  const int first = lines(6000, 40000, true);
  CHECK(first >= 185 && first <= 200, "%d lines", first);
  talk.quick(radio, 40000); lines(40000, 55000, true); talk.quick(radio, 55000);
  const int more = lines(55000, 90000, true);
  CHECK(more >= 185 && more <= 200, "%d lines", more);
  talk.quick(radio, 90000);
  CHECK(lines(90000, 95000, false) == 0);
  CHECK(lines(95000, 100000, true) >= 45);
  talk.begin(radio, 100000);
  CHECK(lines(100000, 110000, true) == 0);

  // the numbers: a disconnect frame counts as management frame and in "k"
  talk.begin(radio, clock_ms = 200000);
  talk.quick(radio, clock_ms);
  hear(mgmt(12, 7, 1, 1, 1)); hear(data_frame(7, 1, true)); hear(control(11, 1, 7, 100, 16));
  talk.listen(radio, 200100, true, 6, 7);
  text.assign(out, static_cast<size_t>(talk.next(radio, 200100, 200100, false, out)));
  CHECK(text == "{\"t\":\"guard_live\",\"up\":200100,\"ms\":100,\"m\":1,\"d\":1,\"c\":1,\"b\":114,"
      "\"k\":1}\n", "%s", text.c_str());
}

// following somebody who is silent; asking for frames when none is kept
static void nobody_there() {
  radio.clear(1); talk = Talk{}; talk.begin(radio, 1000);
  put_mac(radio.follow.mac, 5); radio.follow.on = 1; talk.follow(radio, 1000);
  int lines = 0;
  for (uint32_t ms = 1000; ms < 21000; ms += 50) {
    talk.listen(radio, ms, true, 6, 7);
    text.assign(out, static_cast<size_t>(talk.next(radio, ms, ms, false, out)));
    if (talk.what == Say::TRACK) {
      lines++;
      CHECK(field("n") == 0 && text.find("rssi") == std::string::npos);
    }
    talk.went(radio, ms, 7);
  }
  CHECK(lines == 19 || lines == 20, "%d lines in 20 seconds", lines);
  talk.prove(radio, 21000, 21000);
  text.assign(out, static_cast<size_t>(talk.next(radio, 21000, 21000, true, out)));
  CHECK(talk.what == Say::PROOF && field("of") == 1
      && text.find("\"frames\":[]") != std::string::npos);
  talk.went(radio, 21000, 7);
  CHECK(!talk.answering() && !radio.frozen);
}

static void search(uint32_t device) { hear(mgmt(4, UINT32_MAX, device, UINT32_MAX, 1, 4)); }
static void call(uint32_t point) { hear(beacon(point, clock_ms * 1000ull, 1)); }
static std::string roster() {                             // all its lines, all of them went out
  std::string all;
  const int parts = talk.rosters.plan(radio, clock_ms, clock_ms);
  for (int part = 0; part < parts; part++) {
    all.append(out, static_cast<size_t>(talk.rosters.write(out, part)));
    talk.rosters.said(part);
  }
  return all;
}
static long told_of(uint32_t who, const char* name) {
  const size_t at = text.find(address(who));
  return at == std::string::npos ? -1 : field(name, at);
}

// The mark of a place has 8 bits: its 256th new owner has the same one as the first.
static void a_place_with_256_owners() {
  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  const uint32_t fresh = STATION_PLACES - STATIONS;
  for (uint32_t a = 1; a <= fresh; a++) { search(a); search(a); }
  roster();
  for (uint32_t a = 0; a < 256 * fresh; a++) search(1000 + a);
  text = roster();
  int rows = 0;
  for (uint32_t a = 255 * fresh; a < 256 * fresh; a++) if (told_of(1000 + a, "n") >= 0) {
    rows++;
    CHECK(told_of(1000 + a, "n") == 1 && told_of(1000 + a, "p") == 1, "device: n %ld, p %ld",
        told_of(1000 + a, "n"), told_of(1000 + a, "p"));
  }
  CHECK(rows == static_cast<int>(fresh), "%d devices", rows);

  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  const uint32_t late = POINT_PLACES - POINTS;
  // the settled ones are heard often enough to keep their places
  auto settled = [] { for (uint32_t a = 1; a <= POINTS; a++) call(a); };
  for (int i = 0; i < 12; i++) settled();
  for (uint32_t a = 1; a <= late; a++) { call(100 + a); call(100 + a); }
  roster();
  for (uint32_t a = 0; a < 256 * late; a++) { call(1000 + a); if (a % 200 == 0) settled(); }
  text = roster();
  rows = 0;
  for (uint32_t a = 255 * late; a < 256 * late; a++) if (told_of(1000 + a, "n") >= 0) {
    rows++;
    CHECK(told_of(1000 + a, "n") == 1, "access point: n %ld", told_of(1000 + a, "n"));
  }
  CHECK(rows == static_cast<int>(late), "%d access points", rows);
}

// Told among the newcomers, then settled: only what came since then may be told.
static void settled_after_it_was_told() {
  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  for (int i = 0; i < 20; i++) for (uint32_t a = 1; a <= POINTS; a++) call(a);
  for (int i = 0; i < 50; i++) call(99);
  text = roster();
  CHECK(told_of(99, "n") == 50, "access point: %ld", told_of(99, "n"));
  clock_ms += 61000;                                      // the first one is silent since then
  for (uint32_t a = 2; a <= POINTS; a++) call(a);
  call(99);
  int place = -1;
  for (int i = 0; i < POINTS; i++) if (radio.pkey[i] == radio.key(Mac(99).b)) place = i;
  CHECK(place >= 0, "it did not settle");
  text = roster();
  CHECK(told_of(99, "n") == 1, "access point: %ld", told_of(99, "n"));

  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  search(7); search(7);
  text = roster();
  CHECK(told_of(7, "n") == 2, "device: %ld", told_of(7, "n"));
  search(7);                                              // the third sign: it settles
  text = roster();
  CHECK(told_of(7, "n") == 1 && told_of(7, "p") == 1, "device: %ld", told_of(7, "n"));
}

// Told among the newcomers, pushed out by others, back within the minute and settled: it counts
// from zero again, and so must the roster.
static void back_after_it_was_pushed_out() {
  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  for (int i = 0; i < 20; i++) for (uint32_t a = 1; a <= POINTS; a++) call(a);
  for (int i = 0; i < 50; i++) call(99);
  roster();
  for (uint32_t a = 0; a < 2 * (POINT_PLACES - POINTS); a++) call(200 + a);
  clock_ms += 61000;
  for (uint32_t a = 2; a <= POINTS; a++) call(a);
  call(99);
  text = roster();
  CHECK(told_of(99, "n") == 1, "access point: %ld", told_of(99, "n"));

  auto others = [] {
    for (uint32_t a = 0; a < 2 * (STATION_PLACES - STATIONS); a++) search(200 + a);
  };
  radio.clear(5); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  search(7); search(7);
  for (int i = 0; i < 2; i++) hear(data_frame(8, 1, false));
  text = roster();
  CHECK(told_of(7, "p") == 2 && told_of(8, "to") == 2, "p %ld, to %ld", told_of(7, "p"),
      told_of(8, "to"));
  others();
  for (int i = 0; i < 3; i++) { hear(data_frame(7, 1, true)); search(8); }
  text = roster();
  CHECK(told_of(7, "n") == 3 && told_of(7, "d") == 3 && told_of(7, "p") == 0,
      "n %ld, d %ld, p %ld", told_of(7, "n"), told_of(7, "d"), told_of(7, "p"));
  CHECK(told_of(8, "n") == 3 && told_of(8, "p") == 3 && told_of(8, "to") == 0,
      "n %ld, p %ld, to %ld", told_of(8, "n"), told_of(8, "p"), told_of(8, "to"));
}

// A number is a place in the tables. When its owner goes and another one comes, nothing of the
// first may be told of the second, and no line may use the number before it was told whose it is.
static void a_number_gets_another_owner() {
  radio.clear(6); talk = Talk{}; talk.begin(radio, clock_ms = 1000);
  crowd.begin(clock_ms);
  all.begin(&crowd, shapes, 320, raws, 96, clock_ms);
  radio.crowd = &crowd;
  talk.all = &all;
  radio.name_own(Mac(1).b);
  auto waves = [](uint32_t device, int many) {
    for (int k = 0; k < many; k++) {
      int8_t iq[128];
      for (int i = 0; i < 128; i++) iq[i] = static_cast<int8_t>(40 + i % 9 * (k % 2));
      clock_ms += 39;                                     // and one more in hear()
      crowd.wave((clock_ms + 1) * 1000, -60, iq, 128, true);
      hear(data_frame(device, 1, true));
      all.gather(clock_ms, clock_ms, false);
    }
  };
  auto line = [](int n) { text.assign(out, static_cast<size_t>(n)); return text; };
  auto rows = [&] { return line(all.write_lines(out, clock_ms, 0)); };
  auto who = [&] { return line(all.write_who(out, radio, clock_ms)); };
  hear(beacon(1, 0, 1));
  waves(100, 12);
  CHECK(rows().find("\"l\":[]") != std::string::npos, "%s", text.c_str());    // not told yet
  CHECK(who().find("[24,\"" + address(100) + "\",0,1]") != std::string::npos, "%s", text.c_str());
  CHECK(rows().find("[24,") == std::string::npos, "the line about him was not sent yet");
  who(); all.who_said(clock_ms);
  CHECK(rows().find("[24,") != std::string::npos && rows().find(",12,-60]") == std::string::npos,
      "his first two waves came before he had a number: %s", text.c_str());
  all.lines_said(clock_ms);
  CHECK(!all.who_due(radio, clock_ms + 1) && !all.who_due(radio, clock_ms + 300), "all is told");

  radio.skey[0] = 0;                                      // as when he was silent for long enough
  waves(101, 7);
  CHECK(radio.skey[0] == radio.key(Mac(101).b), "the place was not given away");
  CHECK(rows().find("[24,") == std::string::npos, "whose is it? %s", text.c_str());
  CHECK(all.who_due(radio, clock_ms + 600), "a new owner is told soon");
  CHECK(who().find("[24,\"" + address(101) + "\",0,1]") != std::string::npos, "%s", text.c_str());
  all.who_said(clock_ms);
  rows();
  const size_t at = text.find("[24,");
  CHECK(at != std::string::npos && text.find(",5,-60]", at) != std::string::npos,
      "only his own five waves count: %s", text.c_str());
  CHECK(all.who_due(radio, clock_ms + 10000), "after ten seconds all of it is said again");

  radio.owns = 0;                                         // a stranger now: only a number
  for (auto& s : radio.st) s.v.flags &= static_cast<uint8_t>(~OWN);
  CHECK(all.who_due(radio, clock_ms + 1200) && who().find("[24,\"\",0,0]") != std::string::npos,
      "%s", text.c_str());
  CHECK(text.find("[0,\"" + address(1) + "\",0,0]") != std::string::npos, "%s", text.c_str());
  radio.crowd = nullptr;
}

int main() {
  Life l{"an ordinary home"}; look_at(l);
  Life full = l;
  full.name = "tables full, a storm";
  full.devices = 64;
  full.points = 12;
  full.rate = 300;
  full.storm = true;
  look_at(full);
  full.name = "... with track and motion"; full.track = full.motion = true; look_at(full);
  Life bad = l;
  bad.name = "every 20th line cannot go out";
  bad.lost = .05;
  bad.storm = true;
  look_at(bad);
  bad.name = "every second line cannot go out"; bad.lost = .5; look_at(bad);
  Life deaf = l; deaf.name = "deaf for three of ten minutes"; deaf.deaf = true; look_at(deaf);
  Life moves = l;
  moves.name = "another channel after half an hour";
  moves.moves = true;
  look_at(moves);
  Life wrap = l;
  wrap.name = "across 49.7 days";
  wrap.track = wrap.motion = true;
  wrap.from = 4294967296.0 - 900000;
  look_at(wrap);
  wrap.name = "across 24.8 days"; wrap.from = 2147483648.0 - 900000; look_at(wrap);
  Life quick = l; quick.name = "a picture that moves"; quick.quick = true; look_at(quick);
  full.name = "... with tables full, storm, track, motion"; full.quick = true; look_at(full);
  quick.name = "... every 20th line cannot go out"; quick.lost = .05; look_at(quick);
  Life waves = l; waves.name = "everybody's waves"; waves.waves = true; look_at(waves);
  waves.hours = full.hours = .3;                          // the raw waves are most of the work
  waves.name = "... on the faster line"; waves.fast = waves.quick = true; look_at(waves);
  full.name = "... all of it, and the tables full"; full.waves = true; look_at(full);
  full.name = "... on the faster line"; full.fast = true; look_at(full);
  a_number_gets_another_owner();
  nobody_there();
  a_picture_that_moves();
  a_place_with_256_owners();
  settled_after_it_was_told();
  back_after_it_was_pushed_out();
  return verdict("talk");
}
