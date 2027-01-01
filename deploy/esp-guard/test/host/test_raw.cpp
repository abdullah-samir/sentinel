// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The waves as the chip gives them, all the way to the line. Every invented wave carries a number
// of its own, so for every row that goes out it is known what must stand in it: each of the 104
// bytes, the gains, the strength and the rate of just this frame, whose it is, and when it was on
// the air. A row goes out once or never. Then the rules for who gets how much: the beams, their end,
// the same share for all others, and half for the receipts that nobody can name.
#include "../../src/guard_talk.h"
#include <math.h>
#include <algorithm>
#include <map>
#include <set>
#include "check.h"
using namespace guard;

static Radio radio; static Talk talk; static Crowd crowd; static Everybody all;
static Shape shapes[320]; static Sample raws[96]; static char out[LINE_LONGEST + 1];
static double chance() { return std::uniform_real_distribution<>(0, 1)(dice); }

struct Given {
  int8_t iq[2 * CARRIERS];
  int agc, fft, rssi, rate;
  double at_ms;
  uint32_t by;
  int told;
};
struct Row { double at_ms; int line; char how; std::string rssi, agc, fft, rate; Bytes iq; };
static std::vector<Given> given;

// A wave of 64 pairs that is like no other one: its number stands in it.
static void make(uint32_t number, int8_t iq[128]) {
  for (int i = 0; i < 128; i++) iq[i] = static_cast<int8_t>(roll(256));
  memcpy(iq + 76, &number, 4);                                // the carriers -26 and -25
}
static Bytes from_base64(const std::string& s) {
  static const std::string LETTERS =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  Bytes b;
  uint32_t v = 0; int bits = 0;
  for (char c : s) {
    if (c == '=') break;
    v = v << 6 | static_cast<uint32_t>(LETTERS.find(c));
    if ((bits += 6) >= 8) b.push_back(static_cast<uint8_t>(v >> (bits -= 8)));
  }
  return b;
}
// The rows of a line {"t":"guard_raw","up":N,"w":[[tenths,line,"how",dBm,agc,fft,rate,"..."],...]}
static std::vector<Row> read(const std::string& text) {
  std::vector<Row> rows;
  const std::string head = "{\"t\":\"guard_raw\",\"up\":";
  CHECK(!text.compare(0, head.size(), head) && text.substr(text.size() - 3) == "]}\n", "%s",
        text.c_str());
  const double up = atof(text.c_str() + head.size());
  for (size_t at = text.find('[') + 1; text[at] == '[';) {
    const size_t end = text.find(']', at);
    std::vector<std::string> part(1);
    for (size_t i = at + 1; i < end; i++)
      if (text[i] == ',') part.push_back(""); else part.back() += text[i];
    CHECK(part.size() == 8, "%s", text.c_str());
    if (part.size() != 8) break;
    rows.push_back({up - atoi(part[0].c_str()) / 10., atoi(part[1].c_str()), part[2][1], part[3],
                    part[4], part[5], part[6], from_base64(part[7].substr(1, part[7].size() - 2))});
    at = end + 2;
  }
  return rows;
}

struct Who {
  uint32_t nr;
  double rate, even = 0;                                      // even: this share comes in step
  uint32_t to = 0;                                            // not 0: only receipts for this one,
  int rssi = 0;                                               // ... and how strong they are
};
struct Life {
  const char* name;
  std::vector<Who> who;                                       // devices of the access point 1
  std::vector<int> beam = {};                                 // which of these
  double seconds = 20, beam_from = 5;
  double late_ms = 3;                                         // the longest way from chip to us
  double radio_off = 0;                                       // its clock is so far away, in us
  double jumps_at = -1, talks = 0;                            // Wi-Fi anew; the old program writes
  bool mute = false;                                          // the chip does not say its gains
  uint32_t from = 10000, up_off = 777;
  int loudest = 127;                                          // of `guard waves on`
};
struct Told {
  std::map<uint32_t, int> rows, from_beam, late_rows;         // of each device; since beam_from;
                                                              // more than 6 s after it
  std::map<uint32_t, long> samples;                           // ... as guard_lines counts them
  std::map<uint32_t, double> gap;                             // the longest between two rows
  double seconds = 0, shift = 0, spread = 0, oldest = 0;
  int lines = 0, bytes = 0, most = 0;                         // most: nameless ones in a second
};

static Told play(const Life& l) {
  Told t;
  radio.clear(dice()); talk = Talk{}; talk.begin(radio, l.from);
  crowd.begin(l.from);
  all.begin(&crowd, shapes, 320, raws, 96, l.from);
  CHECK(all.loudest == 127, "without a limit all of them");
  all.loudest = static_cast<int8_t>(l.loudest);
  radio.crowd = &crowd; talk.all = &all; talk.quick_line = talk.calm = true;
  radio.name_own(Mac(1).b);
  given.clear();
  Pace pace; pace.fast = true;
  std::vector<double> next;
  for (const Who& w : l.who) next.push_back(chance() * 1000 / w.rate);
  std::map<uint32_t, double> last;
  std::map<int, uint32_t> owner;
  std::vector<double> nameless;
  double off = l.radio_off, busy = 0, first = 1e9, latest = -1e9;
  bool aimed = false;
  auto hear = [&](const Bytes& f, double at, double seen, uint32_t by, int rssi = 0) {
    const uint32_t stamp = static_cast<uint32_t>(static_cast<int64_t>(at * 1000 + off));
    const uint32_t ms = l.from + static_cast<uint32_t>(seen);
    Given g{{}, l.mute ? 0 : static_cast<int>(roll(100)),
            l.mute ? 0 : static_cast<int>(roll(80)) - 40,
            rssi ? rssi : -30 - static_cast<int>(roll(60)), static_cast<int>(8 + roll(17)), at,
            by, 0};
    if (g.rate == ALL_SPEEDS) g.rate = NOBODY;                // one that the driver cannot name
    int8_t iq[128]; make(static_cast<uint32_t>(given.size()), iq);
    carriers(g.iq, iq, true);
    given.push_back(g);
    crowd.wave(stamp, static_cast<int8_t>(g.rssi), iq, 128, true, static_cast<uint8_t>(g.agc),
               static_cast<int8_t>(g.fft));
    radio.budget_ms = ms - 1;
    radio.frame(f[0] >> 2 & 3, {at_edge(f), ms, stamp, static_cast<uint16_t>(f.size()),
                                static_cast<int8_t>(g.rssi), 6, static_cast<uint8_t>(g.rate)});
  };
  for (uint32_t ap = 1; ap <= 3; ap++) hear(beacon(ap, 0, 1), 0, .5, ap);
  for (double now = 1; now < l.seconds * 1000; now += 1) {    // milliseconds of our own clock
    const uint32_t ms = l.from + static_cast<uint32_t>(now);
    if (l.jumps_at > 0 && now >= l.jumps_at * 1000 && off == l.radio_off) off = -now * 1000 + 500;
    for (size_t k = 0; k < l.who.size(); k++) {
      while (next[k] + l.late_ms <= now) {                    // at most so late, mostly sooner
        const double at = next[k], way = chance() < .3 ? .05 : chance() * l.late_ms;
        const Who& w = l.who[k];
        hear(w.to ? control(13, w.to, 0, 0, 10) : data_frame(w.nr, 1, true), at,
             std::max(at + way, 1.), w.nr, w.rssi);
        const double step = 1000 / l.who[k].rate;
        next[k] += chance() < l.who[k].even ? step + chance() - .5 : -log(1 - chance()) * step;
      }
    }
    if (!aimed && !l.beam.empty() && now >= l.beam_from * 1000) {
      uint8_t line[BEAMS];
      for (size_t k = 0; k < l.beam.size(); k++)
        for (int i = 0; i < STATIONS; i++)
          if (same(radio.st[i].v.mac, Mac(l.who[static_cast<size_t>(l.beam[k])].nr).b))
            line[k] = static_cast<uint8_t>(POINTS + i);
      all.aim(line, static_cast<int>(l.beam.size()), ms);
      aimed = true;
    }
    if (static_cast<int>(now) % 5 == 0) all.gather(ms, ms - l.from + l.up_off, true);
    talk.listen(radio, ms, true, 6, 7);
    if (now < busy) continue;
    // The old program: it says something for a tenth of a second.
    talk.calm = fmod(now, 1000) >= l.talks * 1000;
    const Say extra = !pace.may(ms) && pace.may(ms, true) ? talk.extra(radio, ms) : Say::NOTHING;
    if (!pace.may(ms) && extra == Say::NOTHING) continue;
    const int n = talk.next(radio, ms, ms - l.from + l.up_off, false, out, extra);
    if (talk.what == Say::NOTHING) continue;
    CHECK(n > 0 && n <= LINE_LONGEST && out[n - 1] == '\n', "%s: %d bytes", l.name, n);
    const std::string text(out, static_cast<size_t>(std::max(n, 0)));
    if (talk.what == Say::RAW && chance() < .02) {            // the old program was quicker
      talk.failed(radio, ms);
      continue;
    }
    pace.sent(ms, n, talk.is_extra());
    busy = now + std::max(2., (n - 128) / 46.);               // the last ones wait in the chip
    if (talk.what == Say::WHO)
      for (int i = 0; i < STATIONS; i++) if (radio.skey[i])
        for (const Who& w : l.who) if (same(radio.st[i].v.mac, Mac(w.nr).b)) owner[24 + i] = w.nr;
    if (talk.what == Say::LINES)
      for (size_t at = text.find("\"l\":[") + 5; text[at] == '['; at = text.find(']', at) + 2) {
        int line, score, many;
        CHECK(sscanf(text.c_str() + at, "[%d,%d,%d", &line, &score, &many) == 3);
        if (now > l.beam_from * 1000) t.samples[line < 24 ? 1 : owner[line]] += many;
      }
    if (talk.what == Say::RAW) {
      CHECK(talk.calm, "%s: a raw wave beside the old program", l.name);
      t.lines++; t.bytes += n;
      for (const Row& r : read(text)) {
        uint32_t number;
        CHECK(r.iq.size() == 104);
        memcpy(&number, r.iq.data(), 4);
        CHECK(number < given.size(), "%s: nobody has sent this", l.name);
        if (number >= given.size()) continue;
        Given& g = given[number];
        CHECK(!memcmp(g.iq, r.iq.data(), 104), "%s: other bytes", l.name);
        CHECK(r.agc == (l.mute ? "null" : std::to_string(g.agc)) &&
              r.fft == (l.mute ? "null" : std::to_string(g.fft)) &&
              r.rate == (g.rate == NOBODY ? "null" : std::to_string(g.rate)) &&
              r.rssi == std::to_string(g.rssi), "%s: gains, rate or strength of another frame",
              l.name);
        CHECK(++g.told == 1, "%s: a row was told twice", l.name);
        const auto who = std::find_if(l.who.begin(), l.who.end(),
                                      [&](const Who& w) { return w.nr == g.by; });
        if (who != l.who.end() && who->to) {                  // -1 is the access point 0
          CHECK(r.how == 'n' && r.line < 0 && r.line >= -24 &&
                same(radio.ap[-1 - r.line].v.head + 10, Mac(who->to).b),
                "%s: line %d %c", l.name, r.line, r.how);
          CHECK(g.rssi <= l.loudest, "%s: %d dBm", l.name, g.rssi);
          nameless.push_back(now);
          t.most = std::max<int>(t.most, std::count_if(nameless.begin(), nameless.end(),
              [&](double at) { return at > now - 1000; }));
        } else {
          CHECK(r.how == 't' && (r.line < 24 ? g.by < 4 : owner[r.line] == g.by),
                "%s: line %d %c", l.name, r.line, r.how);
        }
        const double shift = r.at_ms - l.up_off - g.at_ms, age = now - g.at_ms;
        t.oldest = std::max(t.oldest, age);
        // The first second learns how far the clocks are apart.
        if (now > 3000 && (l.jumps_at < 0 || now < l.jumps_at * 1000 ||
                           now > l.jumps_at * 1000 + 3000)) {
          first = std::min(first, shift); latest = std::max(latest, shift);
        }
        t.rows[g.by]++;
        if (now > l.beam_from * 1000) t.from_beam[g.by]++;
        if (now > (l.beam_from + 6) * 1000) t.late_rows[g.by]++;
        if (last.count(g.by)) t.gap[g.by] = std::max(t.gap[g.by], g.at_ms - last[g.by]);
        last[g.by] = std::max(last[g.by], g.at_ms);
      }
    }
    talk.went(radio, ms, 7);
  }
  t.seconds = l.seconds; t.shift = first; t.spread = latest - first;
  int rows = 0; for (auto& r : t.rows) rows += r.second;
  printf("  %-44s%6.1f rows a second, %5.0f bytes, the oldest %3.0f ms, times right to %.2f ms\n",
         l.name, rows / l.seconds, t.bytes / l.seconds, t.oldest, t.spread);
  CHECK(t.oldest <= 500 + l.late_ms + 6, "%s: a row of %.0f ms", l.name, t.oldest);
  CHECK(fabs(t.shift) < 1.2 && t.spread <= .35, "%s: the times are %.2f to %.2f ms off", l.name,
        first, latest);
  CHECK(t.bytes <= l.seconds * (FAST_BYTES_PER_S + 500), "%s", l.name);
  radio.crowd = nullptr;
  return t;
}
static double a_second(const Told& t, uint32_t nr) { return t.rows.at(nr) / t.seconds; }

static std::vector<Who> devices(int many, double rate) {
  std::vector<Who> w;
  for (int i = 0; i < many; i++) w.push_back({static_cast<uint32_t>(100 + i), rate});
  return w;
}
static void shares(const Told& t, const std::vector<Who>& of, double most, const char* name) {
  double low = 1e9, high = 0;
  for (const Who& w : of) {
    low = std::min(low, a_second(t, w.nr));
    high = std::max(high, a_second(t, w.nr));
  }
  CHECK(high <= low * most, "%s: from %.2f to %.2f a second", name, low, high);
}

static void everybody_gets_his_share() {
  Told t = play({"a quiet home: all of it goes out", devices(4, 8)});
  for (uint32_t d = 100; d < 104; d++)
    CHECK(t.from_beam[d] >= t.samples[d] - 4, "%d rows of %ld", t.from_beam[d], t.samples[d]);

  std::vector<Who> many = devices(40, 20);
  t = play({"40 devices, 800 a second", many});
  double all_rows = 0;
  for (const Who& w : many) all_rows += a_second(t, w.nr);
  CHECK(all_rows > 170, "only %.0f a second", all_rows);
  shares(t, many, 1.5, "40 devices");

  many = devices(30, 60);
  many.push_back({200, 1});
  t = play({"30 loud ones and a quiet one", many, {}, 60});
  // His first three frames bring him a place, and two more seconds may go until that was told.
  const long sent = std::count_if(given.begin(), given.end(), [](const Given& g) {
    return g.by == 200; });
  CHECK(t.rows[200] >= (sent - 6) * .95, "of %ld of the quiet one %d", sent, t.rows[200]);
}

static void more_where_it_is_asked_for() {
  std::vector<Who> who = devices(6, 12);
  who.push_back({300, 100, 1});                               // answers a hundred pings a second
  Told t = play({"a beam on one of seven", who, {6}, 16});
  const double beam = t.rows[300] - t.late_rows[300], after = t.late_rows[300] / 5.;
  CHECK(beam > 5 * 85 + 4 * 20, "%.0f rows until a second after the beam", beam);
  CHECK(after > 20 && after < 35, "%.1f a second after its end", after);
  // 166 to 196 in 24 runs, and 358 to 384 if they did
  CHECK(t.samples[300] <= 260, "the board's own scores must not know of it: %ld samples",
        t.samples[300]);
  for (int d = 100; d < 106; d++) CHECK(t.rows[static_cast<uint32_t>(d)] > 16 * 12 * .6);

  who = devices(20, 20);
  for (uint32_t k = 0; k < 3; k++) who.push_back({300 + k, 100, 1});
  t = play({"three beams and 20 others", who, {20, 21, 22}, 10});
  double beams = 0, others = 0;
  for (const Who& w : who) (w.nr < 300 ? others : beams) += t.rows[w.nr];
  CHECK(beams > 5 * 120 && others > 5 * 35 + 4 * 100, "%.0f and %.0f rows", beams, others);
  who.resize(20);
  shares(t, who, 1.7, "the others beside three beams");
}

static void the_time_is_that_of_the_radio() {
  const std::vector<Who> who = devices(5, 20);
  Life l{"some frames are handed over 30 ms late", who};
  l.late_ms = 30; play(l);
  l.late_ms = 3;
  l.name = "its clock runs over after five seconds"; l.radio_off = 4294967296. - 5e6; play(l);
  l.name = "ours runs over"; l.from = 0xffffffff - 8000; play(l);
  l.name = "Wi-Fi is started anew"; l.jumps_at = 8; play(l);
  l.name = "... and its clock was far behind before"; l.radio_off = -3e6; play(l);
}

// A clock that has lost time while Wi-Fi slept: the next times are right again after some seconds.
static void a_clock_that_slips() {
  Clock c{};
  uint32_t lost = 0;
  for (uint32_t us = 0; us < 20000000; us += 9000) {
    if (us == 9000000) lost = 40000;
    const uint32_t way = roll(3000), stamp = us - lost, ours = (us + way) / 1000 * 1000;
    c.learn(ours, stamp);
    const int32_t off = static_cast<int32_t>(c.ours(stamp) - us);
    if ((us > 3000000 && us < 9000000) || us > 14000000)
      CHECK(off > -1000 && off < 300, "%d us at %u", off, us);
  }
}

// Somebody else may run for some milliseconds between our questions for the two clocks. What we
// learn from them must belong together all the same, else all times move for some seconds.
static void two_clocks_one_moment() {
  uint32_t us = 5000000;
  auto passes = [&] { us += roll(20) ? roll(5) : roll(9000); };
  auto ticks = [&] { passes(); return us / 1000; };
  auto up = [&] { passes(); return static_cast<uint64_t>(us / 1000 + 777); };
  for (int k = 0; k < 100000; k++) {
    uint64_t since_start;
    const uint32_t now = one_moment(ticks, up, since_start);
    CHECK(since_start - now == 777, "%d ms apart", static_cast<int>(since_start - now) - 777);
    us += 5000;
    if (us > 4000000000u) us = 5000000;
  }
}

static void what_the_chip_does_not_say() {
  Life l{"a chip that does not say its gains", devices(5, 20)};
  l.mute = true;
  play(l);
}

static void the_old_program_comes_first() {
  Life l{"the old program writes four tenths of the time", devices(40, 20)};
  l.talks = .4;
  const Told t = play(l);
  double all_rows = 0;
  for (auto& r : t.rows) all_rows += r.second / l.seconds;
  CHECK(all_rows > 90 && all_rows < 125, "%.0f a second", all_rows);
}

// Receipts for an access point that nobody can name. While somebody with a name waits they get half
// of the rows, else 150 a second. The board's own scores do not know of them.
static void those_without_a_name() {
  std::vector<Who> who = devices(4, 8);
  who.push_back({500, 40, 0, 1});
  who.push_back({501, 20, 0, 2});
  Told t = play({"a quiet home and 60 nameless ones", who});
  for (const Who& w : who)
    if (!w.to) CHECK(t.from_beam[w.nr] >= t.samples[w.nr] - 4, "%d rows of %ld", t.from_beam[w.nr],
                     t.samples[w.nr]);
    else CHECK(t.rows[w.nr] >= .93 * std::count_if(given.begin(), given.end(), [&](const Given& g) {
      return g.by == w.nr; }) - 4, "%d of %u", t.rows[w.nr], w.nr);
  CHECK(t.samples[1] <= 1, "%ld samples of the access point itself", t.samples[1]);

  who = devices(40, 20);
  who.push_back({500, 300, 0, 1});
  t = play({"40 devices and 300 nameless ones", who});
  double named = 0;
  for (uint32_t d = 100; d < 140; d++) named += a_second(t, d);
  const double half = a_second(t, 500);
  CHECK(half > 80 && half < named * 1.05 && named < half * 1.2, "%.1f and %.1f a second", named,
        half);
  who.pop_back();
  shares(t, who, 1.6, "40 devices beside the nameless ones");

  who = devices(20, 20);
  for (uint32_t k = 0; k < 3; k++) who.push_back({300 + k, 100, 1});
  who.push_back({500, 100, 0, 1});
  t = play({"three beams, 20 others, 100 nameless", who, {20, 21, 22}, 10});
  double beams = 0, others = 0;
  for (const Who& w : who) if (w.nr < 500) (w.nr < 300 ? others : beams) += t.from_beam[w.nr];
  CHECK(a_second(t, 500) > 75 && a_second(t, 500) < 101, "%.1f a second", a_second(t, 500));
  CHECK(beams > others * 2 && others > 5 * 18, "%.0f of the beams, %.0f others", beams, others);

  t = play({"only nameless ones", {{100, 1}, {500, 400, 0, 1}}});
  CHECK(a_second(t, 500) > 140 && t.most <= 165, "%.1f a second, once %d", a_second(t, 500),
        t.most);
  CHECK(a_second(t, 500) <= 151);
  who = {{100, 1}, {500, 700, 0, 2}, {501, 9, 0, 1}, {502, 9, 0, 3}};
  t = play({"a busy neighbour's receipts beside ours", who});
  CHECK(a_second(t, 501) > 7 && a_second(t, 502) > 7, "%.1f and %.1f a second", a_second(t, 501),
        a_second(t, 502));

  Life l{"the Pi's own ones are too strong", {{100, 9}, {500, 100, 0, 1, -20}, {501, 30, 0, 1, -41}}};
  l.loudest = -41;
  t = play(l);
  CHECK(!t.rows.count(500) && a_second(t, 501) > 26, "%.1f a second", a_second(t, 501));
}

// By hand: on the usual line nothing waits, a new owner does not get the waves of the one before
// him, and a wave of somebody whose number was not told yet does not go out.
static void by_hand() {
  uint32_t ms = 1000;
  radio.clear(9); crowd.begin(ms); all.begin(&crowd, shapes, 320, raws, 96, ms);
  radio.crowd = &crowd;
  given.clear();
  auto hear = [&](uint32_t nr, int times, bool fast) {
    for (int k = 0; k < times; k++) {
      ms += 40;
      int8_t iq[128]; make(nr, iq);
      const Bytes f = data_frame(nr, 1, true);
      crowd.wave(ms * 1000, -50, iq, 128, true, 1, 1);
      radio.frame(2, {at_edge(f), ms, ms * 1000, static_cast<uint16_t>(f.size()), -50, 6, 9});
      all.gather(ms, ms, fast);
    }
  };
  auto rows = [&] {
    const int n = all.write_raw(out, ms, ms);
    all.raw_said();
    return read(std::string(out, static_cast<size_t>(n)));
  };
  hear(100, 8, true);
  CHECK(!all.raw_due(ms), "nobody has told whose they are");
  all.write_who(out, radio, ms); all.who_said(ms);
  hear(100, 3, false);
  CHECK(!all.raw_due(ms), "this is the usual line");
  hear(100, 3, true);
  CHECK(all.raw_due(ms));
  std::vector<Row> got = rows();
  CHECK(got.size() == 2 && got[0].at_ms < got[1].at_ms, "the oldest first");
  CHECK(rows().size() == 1 && rows().empty(), "each one once");
  hear(100, 4, true);
  radio.skey[0] = 0;                                          // as when he was silent for long
  hear(101, 5, true);
  CHECK(radio.skey[0] == radio.key(Mac(101).b), "the place was not given away");
  all.write_who(out, radio, ms); all.who_said(ms);
  hear(101, 1, true);
  uint32_t by = 0;
  got = rows();
  if (!got.empty()) memcpy(&by, got[0].iq.data(), 4);
  CHECK(got.size() == 1 && by == 101, "%d rows, the first is of %u", static_cast<int>(got.size()),
        by);
  hear(101, 3, true);
  ms += 600;
  CHECK(!all.raw_due(ms), "too old");
  const uint8_t his = POINTS, somebody = POINTS + 5;          // a new beam ends the one before
  for (bool still_his : {true, false}) {
    all.aim(still_his ? &his : &somebody, 1, ms);
    const uint32_t before = crowd.samples;
    for (int k = 0; k < 100; k++) { ms -= 30; hear(101, 1, true); }             // every 10 ms
    const uint32_t many = crowd.samples - before;
    CHECK(still_his ? many >= 99 : many <= 34, "%u samples a second", many);
  }
  radio.crowd = nullptr;
}

int main() {
  everybody_gets_his_share();
  more_where_it_is_asked_for();
  the_time_is_that_of_the_radio();
  a_clock_that_slips();
  two_clocks_one_moment();
  what_the_chip_does_not_say();
  the_old_program_comes_first();
  those_without_a_name();
  by_hand();
  return verdict("raw");
}
