// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The two rings of kept frames, compared frame by frame with the rule of the proof team, which is
// written here with plain lists: a repeat is not kept; a disconnect frame older than 10 s makes
// room first, else the oldest of the pair (sender, receiver) that has the most; of the beacons
// the oldest whose sender has no disconnect frame. (From the tests of the builder of the addition.)
#include "../../src/guard_radio.h"
#include <algorithm>
#include <math.h>
#include <map>
#include <set>
#include <tuple>
#include "check.h"
using namespace guard;

struct Frame {
  uint32_t ms, from, to; int number;
  auto key() const { return std::tie(ms, from, to, number); }
  bool operator<(const Frame& o) const { return key() < o.key(); }
  bool operator==(const Frame& o) const { return key() == o.key(); }
};
using List = std::vector<Frame>;
static List kicks, kept_beacons;                         // the model, in order of time

static void model_beacon(const Frame& b) {
  kept_beacons.push_back(b);
  if (kept_beacons.size() <= KEPT) return;
  std::set<uint32_t> named;
  for (auto& k : kicks) named.insert(k.from);
  auto spare = std::find_if(kept_beacons.begin(), kept_beacons.end(),
      [&](const Frame& f) { return !named.count(f.from); });
  kept_beacons.erase(spare == kept_beacons.end() ? kept_beacons.begin() : spare);
}
static void model_kick(const Frame& f, bool again) {
  if (again) for (auto& k : kicks) if (k.number == f.number && k.from == f.from
      && k.to == f.to) return;
  kicks.push_back(f);
  if (kicks.size() <= KEPT) return;
  auto out = kicks.begin();
  if (f.ms - out->ms <= STALE_KICK_MS) {
    std::map<std::pair<uint32_t, uint32_t>, int> has; int most = 0;
    for (auto& k : kicks) most = std::max(most, ++has[{k.from, k.to}]);
    while (has[{out->from, out->to}] != most) ++out;
  }
  kicks.erase(out);
}

static uint32_t number_of(const uint8_t* m) {
  return static_cast<uint32_t>(m[2]) << 24 | static_cast<uint32_t>(m[3]) << 16
      | static_cast<uint32_t>(m[4]) << 8 | m[5];
}
static List sorted(List l) { std::sort(l.begin(), l.end()); return l; }
static List read(const Slot<Kept>* ring) {
  List out;
  for (int i = 0; i < KEPT; i++) {
    Kept k; CHECK(ring[i].copy(k));
    if (k.len) out.push_back({k.ms, number_of(k.b + 10), k.b[4] == 255 ? UINT32_MAX
        : number_of(k.b + 4), le16(k.b + 22) >> 4});
  }
  return sorted(out);
}

static bool round_of(int which) {
  static Radio radio; radio.clear(dice()); kicks.clear(); kept_beacons.clear();
  // At most 8 access points: as many newcomers have a place, and only who has one is kept.
  const uint32_t points = 1 + roll(8), phones = 1 + roll(6);
  const double pace = roll(10) < 3 ? 2000 : roll(2) ? 100 : 12;
  struct Seen { Frame last{}; bool any = false, kept = false; double until = -1, kept_at = -1e9; };
  std::map<uint32_t, Seen> seen; Frame before{};
  double ms = 1000 + (which % 7 == 0 ? 4294967296.0 - 30000 : 0);
  for (int i = 0; i < 1500; i++) {
    ms += pace * roll(1000) / 1000.0;
    const uint32_t t = static_cast<uint32_t>(static_cast<uint64_t>(ms)),
        ap = 1 + (roll(2) ? 0 : roll(points));
    const int number = (i + 1) & 4095;
    auto hear = [&](const Bytes& f) {
      radio.frame(0, {f.data(), t, t * 1000, static_cast<uint16_t>(f.size()), -50, 6});
    };
    if (roll(2)) {
      hear(beacon(ap, static_cast<uint64_t>(ms * 1000), number));
      Seen& s = seen[ap]; s.last = {t, ap, UINT32_MAX, number}; s.any = true; s.kept = false;
      if (ms < s.until && ms - s.kept_at >= WATCH_STEP_MS) {
        model_beacon(s.last);
        s.kept_at = floor(ms);
        s.kept = true;
      }
    } else {
      const bool again = before.from && roll(10) < 4;
      Frame k = again
          ? before : Frame{t, ap, roll(10) < 3 ? UINT32_MAX : 100 + roll(phones), number};
      k.ms = t; before = k;
      Bytes f = mgmt(roll(2) ? 12 : 10, k.to, k.from, k.from, k.number); if (again) f[1] |= 8;
      hear(f); model_kick(k, again);
      Seen& s = seen[k.from];
      if (s.any && !s.kept && t - s.last.ms < 5000) {
        model_beacon(s.last);
        s.kept = true;
        s.kept_at = floor(ms) - (t - s.last.ms);
      }
      s.until = floor(ms) + WATCH_MS;
    }
    const bool a = read(radio.kick) == sorted(kicks),
        b = read(radio.beacon) == sorted(kept_beacons);
    CHECK(a, "round %d, frame %d: disconnect frames", which, i);
    CHECK(b, "round %d, frame %d: beacons", which, i);
    if (!a || !b) return false;
  }
  return true;
}

int main(int n, char** v) {
  const int rounds = n > 1 ? atoi(v[1]) : 60;
  for (int i = 0; i < rounds; i++) round_of(i);
  return verdict("rings");
}
