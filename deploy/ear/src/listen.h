// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// What an extra ear hears, and of whom it is allowed to tell.
//
// Who sent a frame or a receipt is found out by the very file that the box's own board uses
// (deploy/esp-guard/src/guard_radio.h), so a wave means the same wherever it was measured. Around
// it stand three small things: the list of the box, by which everybody else's waves are dropped on
// the spot; the clocks; and whether the own access point can still be heard.
//
// Pure logic, like guard_radio.h: one writer (the Wi-Fi task, in which both callbacks run), one
// reader (our task). Nothing of a frame is kept but what guard_radio.h keeps, and nothing of its
// contents.
#pragma once
#include <algorithm>

#include "../../esp-guard/src/guard_radio.h"
#include "talk.h"

namespace ear {
namespace {                                   // for one file only, as in guard_radio.h

constexpr int PEOPLE = 400;                   // so many of the box's list have room here
constexpr uint32_t CLOCK_TURN_US = 4000000, ANOTHER_CLOCK_US = 1000000;

// ------------------------------------------------------------------ of whom the box wants to hear
// The list comes in parts, in any order, and each part more than once. It counts when it is whole.
class People {
 public:
  uint32_t version = 0;                       // 0: none
  int many = 0;

  // One more part. True: now there is another list than before.
  bool part(const Part& p, const uint8_t* body) {
    if (p.version == version) return false;
    if (p.version != coming || p.parts != parts) {
      coming = p.version;
      parts = p.parts;
      missing = p.parts;
      waiting = 0;
      memset(here, 0, sizeof(here));
    }
    uint32_t& bits = here[p.part >> 5];
    const uint32_t bit = 1u << (p.part & 31);
    if (bits & bit) return false;
    bits |= bit;
    for (int i = 0; i < p.many && waiting < PEOPLE; i++) next()[waiting++] = entry(body, i);
    if (--missing) return false;
    turn = !turn;                             // those that waited are the list now
    many = waiting;
    version = coming;
    std::sort(list(), list() + many, [](const Entry& a, const Entry& b) {
      return memcmp(a.mac, b.mac, 6) < 0;
    });
    coming = 0;
    return true;
  }
  void forget() { version = coming = 0; many = 0; }
  int number_of(const uint8_t* mac) const {   // -1: the box does not want to hear of him
    const Entry* end = list() + many;
    const Entry* at = std::lower_bound(list(), end, mac, [](const Entry& e, const uint8_t* m) {
      return memcmp(e.mac, m, 6) < 0;
    });
    return at != end && !memcmp(at->mac, mac, 6) ? at->number : -1;
  }
  const Entry& at(int i) const { return list()[i]; }

 private:
  Entry* list() { return entries[turn]; }
  const Entry* list() const { return entries[turn]; }
  Entry* next() { return entries[!turn]; }
  Entry entries[2][PEOPLE];
  uint32_t coming = 0, here[8] = {};
  int waiting = 0, missing = 0;
  uint8_t parts = 0;
  bool turn = false;
};

// ------------------------------------------------------------------ the clocks
// The radio stamps frames with a clock of its own, which begins anew with the Wi-Fi. What goes to
// the box is told in the ear's one clock, which never jumps while it runs. Both come from the same
// crystal, so between them lies one number: the least that a frame needed from its stamp to us.
class Clock {
 public:
  GUARD_FAST void look(uint32_t stamp, uint32_t now) {        // the Wi-Fi task, with each frame
    const uint32_t off = now - stamp;
    const int32_t more = static_cast<int32_t>(off - least);
    if (!known || more > static_cast<int32_t>(ANOTHER_CLOCK_US)) {
      before = off;
      least = off;
      since = now;
      known = true;
    } else if (now - since > CLOCK_TURN_US) {
      before = least;                         // in this order: a reader finds one of the two
      guard::fence();
      least = off;
      since = now;
    } else if (more < 0) {
      least = off;
    }
  }
  uint32_t ours(uint32_t stamp) const { return stamp + offset(); }
  uint32_t offset() const {
    const uint32_t a = least;
    guard::fence();
    const uint32_t b = before;
    const int32_t more = static_cast<int32_t>(a - b);
    return more > 0 && more < static_cast<int32_t>(ANOTHER_CLOCK_US) ? b : a;
  }

 private:
  volatile uint32_t least = 0, before = 0;
  uint32_t since = 0;
  volatile bool known = false;
};

struct Beat { uint32_t low, high, at, n; };   // the access point's clock in its last beacon, and
                                              // the radio's stamp of that one; n: 0 for none yet
struct Heard {                                // a wave of somebody on the list
  Wave wave;                                  // `at` is the radio's stamp until it goes out
  uint32_t ms;                                // when its frame was handed to us
  uint8_t line;                               // his place in the tables: for taking turns
  bool beam;                                  // the box asked for more of him
};

// ------------------------------------------------------------------ the ear itself
class Listen {
 public:
  guard::Radio radio;
  guard::Crowd crowd;                         // in use while waves are measured
  Clock clock;

  void begin(uint32_t random) {
    radio.clear(random);
    memset(static_cast<void*>(&beat), 0, sizeof(beat));
    point_ms = 0;
    connected = false;
    forget_lines();
  }

  // --- the Wi-Fi task ---
  GUARD_FAST void frame(int kind, const guard::Rx& r, uint32_t now_us) {
    clock.look(r.us, now_us);
    radio.frame(kind, r);
    if (!connected || r.len < 16 || (kind == 1 && (r.b[0] >> 4) - 8u > 3)) return;
    if (!guard::alike(r.b + 10, point)) return;
    point_ms = r.ms;
    if (r.b[0] != 0x80 || r.len < guard::HEAD) return;
    beat.open();
    beat.v.low = guard::le32(r.b + 24);
    beat.v.high = guard::le32(r.b + 28);
    beat.v.at = r.us;
    beat.v.n++;
    beat.close();
  }

  // --- our task, while the callbacks stand aside ---
  void measure(bool yes, uint32_t now) {
    if (yes == (radio.crowd != nullptr)) return;
    if (yes) {
      measured_before += crowd.tally.waves;
      crowd.begin(now);
      read = 0;
    }
    radio.crowd = yes ? &crowd : nullptr;
  }
  // To this access point; null: to none. That we are connected is no sign that we hear it.
  void belongs(const uint8_t* mac) {
    connected = mac != nullptr;
    if (!mac) return;
    memcpy(point, mac, 6);
    beat.v.n = 0;
  }
  // The own access points: guard_radio.h knows four. The one that we belong to is among them.
  void listed(const People& people) {
    radio.owns = 0;
    if (connected) radio.name_own(point);
    for (int i = 0; i < people.many && radio.owns < guard::OWNS; i++)
      if (people.at(i).kind == POINT) radio.name_own(people.at(i).mac);
    forget_lines();
  }

  // --- our task, at any time ---
  uint32_t measured() const { return measured_before + crowd.tally.waves; }
  uint32_t last_of_point() const { return point_ms; }
  Beat beacon() const {
    Beat b;
    return beat.copy(b) && connected ? b : Beat{};
  }
  // The new waves of everybody on the list, one after the other. Returns how many were lost because
  // nobody came for them in time.
  template <class Take> uint32_t gather(const People& people, Take take) {
    if (!radio.crowd) return 0;
    uint32_t lost = 0;
    const uint32_t until = crowd.samples;
    if (until - read > guard::READY) {
      lost = until - read - guard::READY;
      read = until - guard::READY;
    }
    for (; read != until; read++) {
      guard::Sample s;
      const bool whole = crowd.ready[read % guard::READY].copy(s);
      if (!whole || crowd.samples - read > guard::READY) { lost++; continue; }
      const int number = number_of(people, s.line, s.gen);
      if (number < 0) continue;
      Heard h;
      h.wave.at = s.us;
      h.wave.number = static_cast<uint16_t>(number);
      h.wave.how = static_cast<uint8_t>(s.group & 3);
      h.wave.rssi = s.rssi;
      h.wave.agc = s.agc;
      h.wave.fft = s.fft;
      const uint8_t rate = s.rate & static_cast<uint8_t>(~guard::MORE);
      h.wave.rate = rate < guard::ALL_SPEEDS ? rate : 255;
      memcpy(h.wave.iq, s.iq, sizeof(h.wave.iq));
      h.ms = s.ms;
      h.line = s.line;
      h.beam = crowd.beam[s.line];
      take(h);
    }
    return lost;
  }
  // Of these numbers as many waves as there are. Asked again now and then: somebody may have got
  // his place, or another one, only since.
  void aim(const uint16_t* numbers, int many) {
    uint8_t lines[guard::BEAMS];
    int found = 0;
    for (int k = 0; k < many; k++)
      for (int i = 0; i < guard::LINES && found < guard::BEAMS; i++)
        if (known[i].looked && known[i].number == numbers[k]) {
          lines[found++] = static_cast<uint8_t>(i);
          break;
        }
    crowd.aim(lines, found);
  }

 private:
  static_assert(int(NAMED) == int(guard::BY_NAME) && int(OF_POINT) == int(guard::FROM_POINT) &&
                int(OF_DEVICE) == int(guard::FROM_DEVICE) &&
                int(OF_NOBODY) == int(guard::NAMELESS) &&
                IQ_BYTES == 2 * guard::CARRIERS, "both say it with the same numbers");
  struct Known { int32_t number; uint8_t gen; bool looked; };

  void forget_lines() { for (Known& k : known) k.looked = false; }
  // Whoever has this place in the tables: his number, -1 for somebody who is not on the list.
  int number_of(const People& people, int line, uint8_t gen) {
    Known& k = known[line];
    if (k.looked && k.gen == gen) return k.number;
    uint8_t mac[6], now;
    if (line < guard::POINTS) {
      guard::Point p;
      if (!radio.ap[line].copy(p)) return -1;
      memcpy(mac, p.head + 10, 6);
      now = p.gen;
    } else {
      guard::Station s;
      if (!radio.st[line - guard::POINTS].copy(s)) return -1;
      memcpy(mac, s.mac, 6);
      now = s.gen;
    }
    if (now != gen) return -1;                // it was given to somebody else meanwhile
    k = {people.number_of(mac), gen, true};
    return k.number;
  }

  guard::Slot<Beat> beat;
  volatile uint32_t point_ms;
  volatile bool connected;
  uint8_t point[6];
  uint32_t read = 0, measured_before = 0;
  Known known[guard::LINES];
};

}  // namespace
}  // namespace ear
