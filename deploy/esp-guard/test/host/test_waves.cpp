// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// Whose wave is it? An invented air in which everybody waits for his turn as the rules of Wi-Fi
// say, with everything that could lead to a wrong name: receipts that get lost, frames that this
// board cannot read, repetitions, groups, bursts, devices that change their access point, frames
// that the driver throws away. The wave itself says who really sent it (its first bytes hold his
// number), so every name that is given can be looked at.
#include "../../src/guard_talk.h"
#include <algorithm>
#include <deque>
#include "check.h"
using namespace guard;

static double chance() { return std::uniform_real_distribution<>(0, 1)(dice); }

struct OnAir {
  double at;                            // microseconds
  uint32_t by;                          // who really sent it
  int kind;
  Bytes frame;
  uint8_t speed, flags;
  bool heard = true;                    // else this board cannot read it
};
struct Air {
  const char* name;
  bool ends;                            // frames are stamped at their end
  double weak = .1, lost = .05;         // share of frames that we / that their receiver misses
  double fast = .3;                     // share of data frames that we cannot read by their kind
  int most = 8;                         // frames that the driver hands over at once
  double thrown = 0;                    // share of frames that it throws away after their wave
  double off = 0;                       // the stamp of a frame of 802.11n is late by so much
  bool roam = false;                    // devices change over to other access points, also unheard
};

static Radio radio;
static Crowd crowd;
static constexpr uint32_t POINTS_HERE = 3, DEVICES = 14;
static uint32_t home_of[DEVICES];       // the access point of each device
static uint32_t device_nr(uint32_t d) { return 100 + d; }
static uint32_t air_of(const OnAir& f) {
  Rx r{};
  r.len = static_cast<uint16_t>(f.frame.size());
  r.speed = f.speed;
  r.flags = f.flags & SHORT_GUARD;
  return crowd.air(r);
}

// The exchanges, each with the pauses that the rules ask for.
class Channel {
 public:
  explicit Channel(const Air& a) : air_(a) {}
  double now = 5000;
  std::vector<OnAir> out;

  void turn() {
    now += 28 + 9 * roll(32) + (chance() < .3 ? roll(3000) : 0);
    const uint32_t d = roll(DEVICES), x = device_nr(d);
    if (air_.roam && chance() < .01) home_of[d] = 1 + roll(POINTS_HERE);
    const uint32_t a = home_of[d];
    const double what = chance();
    if (what < .10) { send(a, 0, beacon(a, static_cast<uint64_t>(now), ++nr_ & 4095), 0); return; }
    if (what < .16) { send(x, 0, mgmt(4, UINT32_MAX, x, UINT32_MAX - 1, ++nr_ & 4095), 0); return; }
    if (what < .20) {                   // to everybody: nobody answers
      Bytes f = data_frame(x, a, false, true, 300);
      memset(&f[4], 255, 6);
      send(a, 2, f, some_speed());
      return;
    }
    if (what < .24) {                   // no receipt wanted; the next one of the burst follows
      Bytes f = data_frame(x, a, false, true, 200);
      f[24] = 0x20;
      send(a, 2, f, some_speed());
      now += 16;
      ask(a, x, data_frame(x, a, false, true, 60 + roll(1400)), 2, some_speed(), 13);
      return;
    }
    if (what < .30) {                   // the way is reserved first, then a group and its receipt
      if (!ask(a, x, control(11, x, a, 400, 16), 1, 9, 12)) return;
      now += 16;
      Bytes f = data_frame(x, a, false, true, 1400);
      send(a, 2, f, 23, GROUPED, chance() >= air_.fast);
      now += 16;
      send(x, 1, control(9, a, x, 0, 28), 9);
      return;
    }
    if (what < .34) {                   // a device reserves the way for itself
      send(x, 1, control(12, x, 0, 200, 10), 9);
      now += 16;
      ask(x, a, data_frame(x, a, true, true, 700), 2, some_speed(), 13);
      return;
    }
    if (what < .38) { ask(x, a, control(10, a, x, 0xC001, 16), 1, 9, 13); return; }
    if (what < .39) {                   // access point 3 is a repeater of number 1, with one
      const bool up = chance() < .5;    // address for both sides
      ask(up ? 3 : 1, up ? 1 : 3, data_frame(3, 1, up, true, 300), 2, some_speed(), 13);
      return;
    }
    if (what < .41) {                   // looks at another access point, which answers
      const uint32_t other = air_.roam ? 1 + roll(POINTS_HERE) : a;
      ask(x, other, mgmt(11, other, x, other, ++nr_ & 4095, 6), 0, 11, 13);
      return;
    }
    if (what < .44) {                   // an answer to a search: it goes to one device only
      Bytes f = beacon(a, static_cast<uint64_t>(now), ++nr_ & 4095);
      f[0] = 0x50;
      put_mac(&f[4], x);
      ask(a, x, f, 0, 11, 13);
      return;
    }
    const bool up = chance() < .5;
    const int frames = chance() < .2 ? 3 : 1;                 // a burst holds the channel
    for (int k = 0; k < frames; k++) {
      const uint32_t to = k ? device_nr(roll(DEVICES)) : x;
      const bool goes = up || home_of[to - 100] == a;
      if (!goes) continue;
      const Bytes f = data_frame(up ? x : to, a, up, true, 40 + roll(1460));
      if (!ask(up ? x : a, up ? a : to, f, 2, some_speed(), 13)) break;
      now += 16;
    }
  }

 private:
  uint8_t some_speed() const {
    static const uint8_t usual[] = {9, 13, 12, 11, 16, 19, 23, 21};
    return usual[roll(8)];
  }
  void send(uint32_t by, int kind, const Bytes& f, uint8_t speed, uint8_t flags = 0,
            bool readable = true) {
    OnAir o{now, by, kind, f, speed, flags};
    o.heard = readable && chance() >= air_.weak;
    out.push_back(o);
    now += air_of(o) + (flags & GROUPED ? 300 : 0);
  }
  // Sends until a receipt comes. The pauses are the shortest that can be.
  bool ask(uint32_t by, uint32_t to, const Bytes& f, int kind, uint8_t speed, int receipt) {
    const bool readable = chance() >= air_.fast;
    for (int k = 0; k < 3; k++) {
      Bytes g = f;
      if (k) g[1] |= 8;
      send(by, kind, g, speed, chance() < .3 ? SHORT_GUARD : 0, readable);
      if (chance() >= air_.lost) {
        now += 16;
        send(to, 1, control(receipt, by, 0, 0, 10), chance() < .7 ? 9 : 11);
        return true;
      }
      now += 45 + 19 + 9 * roll(16);
    }
    return false;
  }
  const Air& air_;
  int nr_ = 0;
};

struct Score { long waves = 0, right = 0, strays = 0, devices = 0, answered = 0, nameless = 0; };
static uint32_t read_samples, first_ms;
static bool may_stray;

// What our task finds in the ring: is it the one who really sent it?
static void look(Score& s) {
  for (; read_samples != crowd.samples; read_samples++) {
    Sample got;
    CHECK(crowd.ready[read_samples % READY].copy(got));
    uint32_t by;
    memcpy(&by, got.iq, 4);
    if ((got.group & 3) == NAMELESS) {                        // whose it is for must be right, ...
      s.nameless++;
      CHECK(got.line < POINTS && same(radio.ap[got.line].v.head + 10,
                                      reinterpret_cast<const uint8_t*>(got.iq + 4)),
            "a receipt for somebody else stands at access point %d", got.line);
      CHECK(by >= device_nr(0) || (by == 1 && same(radio.ap[got.line].v.head + 10, Mac(3).b)) ||
            (by == 3 && same(radio.ap[got.line].v.head + 10, Mac(1).b)), "of %u for %d", by, got.line);
      continue;
    }
    const uint8_t* named = got.line < POINTS ? radio.ap[got.line].v.head + 10
                                             : radio.st[got.line - POINTS].v.mac;
    const bool right = same(named, Mac(by).b);
    const int how = got.group & 3;
    if (right) s.right++;
    // The one mistake that can happen: a device has gone to another access point, nothing of that
    // could be heard, and then a receipt of the new one is taken for one of the old.
    if (!right && may_stray && how == FROM_POINT && by <= POINTS_HERE) { s.strays++; continue; }
    CHECK(right, "a wave of %u stands at line %d (how %d)", by, got.line, how);
    CHECK(how == BY_NAME || (how == FROM_POINT) == (got.line < POINTS));
    if (how == FROM_DEVICE) s.devices++;
  }
}

static Score listen(const Air& a, double seconds) {
  Score s;
  for (uint32_t& h : home_of) h = 1 + roll(POINTS_HERE);
  radio.clear(dice());
  crowd.begin(0);
  radio.crowd = &crowd;
  read_samples = 0;
  may_stray = a.roam;
  Channel channel(a);
  const uint32_t skew = dice();                               // the radio's clock runs over
  std::vector<OnAir> batch;
  struct { double at, answered_at; } last = {};
  double taken = 0;
  uint32_t last_ms[POINTS] = {};
  auto stamp = [&](const OnAir& f) {
    const double late = (a.ends ? air_of(f) + (f.flags & GROUPED ? 300 : 0) : 0) +
                        (f.speed >= OLD_SPEEDS && !a.ends ? a.off : 0) + roll(2);
    return static_cast<uint32_t>(static_cast<uint64_t>(f.at + late)) + skew;
  };
  while (channel.now < seconds * 1e6) {
    channel.out.clear();
    channel.turn();
    for (const OnAir& f : channel.out) if (f.heard) batch.push_back(f);
    if (static_cast<int>(batch.size()) < 1 + static_cast<int>(roll(static_cast<uint32_t>(a.most))))
      continue;
    // The driver: the waves of all that wait, then the frames.
    for (size_t from = 0; from < batch.size(); from += static_cast<size_t>(a.most)) {
      const size_t to = std::min(batch.size(), from + static_cast<size_t>(a.most));
      for (size_t k = from; k < to; k++) {
        const OnAir& f = batch[k];
        if (f.speed < 8) continue;                            // slow frames have none
        int8_t iq[128] = {};
        memcpy(iq + 76, &f.by, 4);
        memcpy(iq + 80, &f.frame[4], 6);                      // and to whom
        crowd.wave(stamp(f), -60, iq, 128, true);
        s.waves++;
        // A receipt whose question we have heard, and it came just before: that one must be named.
        if (f.kind == 1 && f.frame[0] >> 4 >= 12 && last.at > 0 && last.answered_at + 1 > f.at)
          s.answered++;
        last = {f.at, f.at + air_of(f) + 16};
      }
      // Stamps have a little chance in them; the frame's own is the same as that of its wave.
      for (size_t k = from; k < to; k++) {
        const OnAir& f = batch[k];
        uint32_t us = stamp(f);
        for (const auto& e : crowd.early) if (e.waits && e.us - us + 3 < 6) { us = e.us; break; }
        if (chance() < a.thrown) continue;
        // Never more than eight frames in one millisecond: that brake is not what is looked at.
        const uint32_t ms = static_cast<uint32_t>(f.at / 1000) + first_ms;
        const uint8_t* b = at_edge(f.frame);
        radio.budget_ms = ms - 1;
        const Crowd::Tally was = crowd.tally;
        const long nameless = s.nameless;
        radio.frame(f.kind, {b, ms, us, static_cast<uint16_t>(f.frame.size()), -60, 6, f.speed,
                             f.flags});
        look(s);
        // ... and it comes exactly when the board has no name for an ACK that an access point gets
        // (one in a millisecond for each of them).
        const int to = f.kind == 1 && f.frame[0] >> 4 == 13 ? radio.point_of(&f.frame[4]) : -1;
        const Crowd::Tally& is = crowd.tally;
        const bool open = to >= 0 && is.met > was.met && is.answers == was.answers &&
                          is.bonds == was.bonds && (!last_ms[to] || last_ms[to] != ms);
        CHECK(s.nameless - nameless == open, "%ld nameless ones for a receipt that has %s name",
              s.nameless - nameless, open ? "no" : "a");
        if (open) last_ms[to] = ms;
      }
    }
    taken = channel.now;
    batch.clear();
  }
  CHECK(taken > 0);
  return s;
}

// ---- single cases, by hand ----
struct Try {
  explicit Try(bool ends) : ends_(ends) {
    radio.clear(dice());
    crowd.begin(0);
    radio.crowd = &crowd;
    radio.stamps = ends ? -MOST_VOTES : MOST_VOTES;
    for (int k = 0; k < 4; k++) {
      for (uint32_t a = 1; a <= 2; a++) hear(0, beacon(a, 0, k), 0, 5000);
      hear(2, data_frame(100, 1, true), 9, 5000);
      hear(2, data_frame(101, 1, true), 9, 5000);
      hear(2, data_frame(102, 2, true), 9, 5000);
    }
  }
  // `gap`: from the end of the frame before to the beginning of this one.
  void hear(int kind, const Bytes& f, uint8_t speed, double gap, uint8_t flags = 0,
            bool wave = true) {
    OnAir o{0, 0, kind, f, speed, flags};
    at_ += gap;
    const double end = at_ + air_of(o);
    const uint32_t us = static_cast<uint32_t>(ends_ ? end : at_), ms = ++ms_ * 100;
    int8_t iq[128] = {};
    const uint32_t before = crowd.samples;
    if (wave && speed >= 8) crowd.wave(us, -60, iq, 128, true);
    radio.frame(kind, {at_edge(f), ms, us, static_cast<uint16_t>(f.size()), -60, 6, speed, flags});
    at_ = end;
    said = nullptr;
    open_ = -1;
    if (crowd.samples != before) {
      Sample s;
      CHECK(crowd.ready[before % READY].copy(s));
      if ((s.group & 3) == NAMELESS) { open_ = s.line; return; }
      memcpy(who_, s.line < POINTS ? radio.ap[s.line].v.head + 10 : radio.st[s.line - POINTS].v.mac,
             6);
      said = who_;
    }
  }
  bool nobody() const { return !said; }
  bool is(uint32_t n) const { return said && same(said, Mac(n).b); }
  // A receipt for this access point (0: for none) goes out without a name.
  bool open(uint32_t ap) const {
    return !said && (ap ? open_ >= 0 && same(radio.ap[open_].v.head + 10, Mac(ap).b) : open_ < 0);
  }
  const uint8_t* said = nullptr;
 private:
  bool ends_;
  double at_ = 1000;
  int open_ = -1;
  uint32_t ms_ = 0;
  uint8_t who_[6];
};
static Bytes ack(uint32_t to) { return control(13, to, 0, 0, 10); }
static Bytes cts(uint32_t to) { return control(12, to, 0, 0, 10); }

static void by_hand(bool ends) {
  const Bytes down = data_frame(100, 1, false, true, 1200), up = data_frame(100, 1, true, true, 90);
  {
    Try t(ends);                                              // the plain cases
    t.hear(2, down, 9, 300); CHECK(t.is(1));
    t.hear(1, ack(1), 9, 16); CHECK(t.is(100), "a device's receipt");
    t.hear(2, up, 13, 300); CHECK(t.is(100));
    t.hear(1, ack(100), 9, 16); CHECK(t.is(1), "an access point's receipt");
    t.hear(1, control(11, 101, 1, 400, 16), 9, 300);
    t.hear(1, cts(1), 9, 16); CHECK(t.is(101), "the answer to a reservation");
    t.hear(1, control(10, 1, 101, 0, 16), 9, 300);
    t.hear(1, ack(101), 9, 16); CHECK(t.is(1), "the answer to one who has woken up");
  }
  {
    Try t(ends);                                              // the frame before was not heard
    t.hear(1, ack(100), 9, 900); CHECK(t.is(1), "the bond is enough for an access point");
    t.hear(1, ack(1), 9, 900); CHECK(t.nobody(), "nobody knows whose this is");
    CHECK(t.open(1), "but for whom it is");
    t.hear(1, cts(100), 9, 900); CHECK(t.nobody(), "somebody may reserve the way for himself");
    CHECK(t.open(0));
    t.hear(1, cts(1), 9, 900); CHECK(t.open(0), "an access point may do that, too");
    t.hear(1, ack(777), 9, 900); CHECK(t.open(0), "a receipt for somebody without a number");
  }
  {
    Try t(ends);                                              // 2 is a repeater of 1
    t.hear(2, data_frame(2, 1, true), 13, 300);
    t.hear(1, ack(2), 9, 16); CHECK(t.is(1), "it has just asked for it");
    t.hear(1, ack(2), 9, 900); CHECK(t.open(2), "or one of its own devices has sent it");
  }
  {
    Try t(ends);                                              // the receipt got lost
    t.hear(2, down, 9, 300);
    t.hear(1, ack(1), 9, 108); CHECK(t.nobody(), "it belongs to a frame that was not heard");
    t.hear(2, down, 9, 300);
    t.hear(2, data_frame(101, 1, false, true, 1200), 9, 90);
    t.hear(1, ack(1), 9, 16); CHECK(t.is(101), "the last one counts");
  }
  {
    Try t(ends);                                              // another frame in between
    t.hear(2, down, 9, 300);
    t.hear(2, data_frame(102, 2, true), 9, 28);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody());
    t.hear(2, down, 9, 300);
    t.hear(1, ack(2), 9, 16); CHECK(t.nobody(), "a receipt for somebody else");
    CHECK(t.open(2));
    t.hear(2, down, 9, 300);
    t.hear(1, cts(1), 9, 16); CHECK(t.nobody(), "a receipt of another kind");
  }
  {
    Try t(ends);                                              // nobody was asked
    Bytes all = down; memset(&all[4], 255, 6);
    t.hear(2, all, 9, 300);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody(), "to everybody");
    Bytes none = down; none[24] = 0x20;
    t.hear(2, none, 9, 300);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody(), "it did not want one");
    t.hear(2, down, 23, 300, GROUPED);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody(), "groups are answered in another way");
    t.hear(1, control(9, 1, 100, 0, 28), 9, 16); CHECK(t.is(100), "with the sender's name");
  }
  {
    Try t(ends);                                              // to one who has no number
    t.hear(2, data_frame(555, 1, false, true, 300), 9, 300);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody() && t.open(0), "it is known who that was");
    t.hear(0, mgmt(11, 7, 100, 7, 1, 6), 11, 300);            // looks at an unknown access point
    t.hear(1, ack(100), 9, 16); CHECK(t.nobody(), "it was not its own access point");
    t.hear(0, mgmt(11, 2, 100, 2, 1, 6), 11, 300);
    t.hear(1, ack(100), 9, 16); CHECK(t.is(2), "but the one it has talked to");
  }
  {
    Try t(ends);                                              // the time stamps are not known yet
    radio.stamps = 0;
    t.hear(2, down, 9, 300, 0, false);
    t.hear(1, ack(1), 9, 16); CHECK(t.nobody());
    t.hear(0, mgmt(11, 7, 100, 7, 1, 6), 11, 300);
    t.hear(1, ack(100), 9, 16); CHECK(t.nobody(), "it has just talked to another one");
  }
  {
    Try t(ends);                                              // a frame without its wave, and ...
    t.hear(2, up, 9, 300, 0, false); CHECK(t.nobody());
    int8_t iq[128] = {};
    crowd.wave(77, -60, iq, 128, true);                       // ... a wave without its frame
    t.hear(2, up, 9, 300); CHECK(t.is(100));
    crowd.wave(78, -60, iq, 127, true);                       // cut off
    CHECK(crowd.tally.met < crowd.tally.waves);
  }
}

int main() {
  // the time on the air, against the tables of the standard: (22 + 8 x bytes) in whole symbols
  crowd.begin(0);
  const struct { uint8_t speed, flags; int len; uint32_t us; } known[] = {
      {9, 0, 10, 28}, {11, 0, 10, 44}, {10, 0, 10, 32}, {12, 0, 1496, 244}, {0, 0, 10, 304},
      {3, 0, 1496, 1283}, {7, 0, 10, 107}, {16, 0, 96, 164}, {23, 0, 1496, 224},
      {23, SHORT_GUARD, 1496, 206}, {4, 0, 100, 0}, {255, 0, 100, 0}, {23, GROUPED, 1496, 0}};
  for (const auto& k : known) {
    Rx r{};
    r.len = static_cast<uint16_t>(k.len); r.speed = k.speed; r.flags = k.flags;
    CHECK(crowd.air(r) == k.us, "speed %d, %d bytes: %u", k.speed, k.len, crowd.air(r));
  }
  for (bool ends : {false, true}) by_hand(ends);

  const Air airs[] = {
      {"an ordinary channel", false}, {"the same, stamped at the end", true},
      {"half of all is not heard", false, .5, .1}, {"the same, stamped at the end", true, .5, .1},
      {"nobody gets an answer", false, .1, .7}, {"the same, stamped at the end", true, .1, .7},
      {"most is too fast for us", false, .1, .1, .9},
      {"the same, stamped at the end", true, .1, .1, .9},
      {"the driver throws much away", false, .1, .1, .3, 8, .3},
      {"the same, stamped at the end", true, .1, .1, .3, 8, .3},
      {"the stamp comes after the head", false, .2, .2, .3, 8, 0, 16},
      {"frame by frame", false, .2, .2, .3, 1},
      {"devices go from one to another", false, .2, .1, .3, 8, 0, 0, true},
      {"the same, stamped at the end", true, .2, .1, .3, 8, 0, 0, true}};
  for (const Air& a : airs) {
    const Score s = listen(a, 120);
    const Crowd::Tally& t = crowd.tally;
    printf("  %-31s%7ld waves, %6u met, %5u receipts, %5u by the frame before (of %ld), %5u by "
           "the bond; kept %5ld, %5ld of devices, %ld strays, %ld without a name\n", a.name, s.waves, t.met, t.receipts,
           t.answers, s.answered, t.bonds, s.right, s.devices, s.strays, s.nameless);
    CHECK(s.right > 1000 && s.devices > 20 && s.nameless > 20, "%s: hardly anybody is named",
          a.name);
    CHECK(s.strays * 50 <= s.right, "%s: too many strays", a.name);
    CHECK(t.answers <= s.answered && (a.thrown > 0 || t.answers * 100ll >= s.answered * 98ll),
          "%s: %u of %ld", a.name, t.answers, s.answered);
    CHECK((radio.stamps < 0) == a.ends && abs(radio.stamps) >= SURE, "%s: %d", a.name,
          radio.stamps);
    CHECK(crowd.tally.met >= crowd.tally.named && crowd.tally.waves >= crowd.tally.met);
  }
  radio.crowd = nullptr;
  return verdict("waves");
}
