// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// The listening of the addition: what it remembers of the frames that the board hears.
//
// Pure logic: no Arduino, no ESP-IDF, no memory of its own, no clock, no locks. The same file is
// compiled for the chip and on the Pi, where the tests play invented air into it. Everything in
// a frame is hostile, so every length is checked before a byte is read, every table has a fixed
// size, and nobody can push the own network out of a table by inventing addresses.
//
// One writer: the Wi-Fi task, in which both callbacks run. One reader: our own task. The writer
// never waits. Every record has a version that is odd while it is written; the reader copies the
// record and looks whether the version has changed. The reader never writes into a table: it
// remembers what it saw last and takes differences. What our task has to set (the followed
// address, the own access points) it sets while the callback stands aside.
//
// Times are ticks of 1 ms that begin again after 49.7 days: only unsigned ages are compared, and
// nothing in a table is allowed to become that old.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// The way of a frame (class Radio, and what it calls) must not lie in the flash: a program that
// lies there waits about a microsecond for every 32 bytes that the small cache does not hold any
// more, and after a pause it holds none of them. So each function on that way says GUARD_FAST,
// which guard.cpp turns into "in the internal memory", and the smallest ones GUARD_TINY: they are
// written into the place that uses them, whatever the compiler thinks of it. join/check.py proves
// it from the finished program. That memory is scarce: short code counts here, not only quick code.
#ifndef GUARD_FAST
#define GUARD_FAST
#endif
#define GUARD_TINY __attribute__((always_inline)) inline

namespace guard {
namespace {                                   // all of it belongs to the one file that includes it:
                                              // the constants of a function that the linker could
                                              // take from several files would land in the flash

constexpr int STATIONS = 64, YOUNG = 16;      // settled devices, and newcomers: a flood of
constexpr int STATION_PLACES = STATIONS + YOUNG;                // invented ones ends in the latter
constexpr int POINTS = 24, YOUNG_POINTS = 8;  // access points, the same way
constexpr int POINT_PLACES = POINTS + YOUNG_POINTS;
constexpr int KEPT = 32;                      // frames in each of the two proof rings
constexpr int HEAD = 36;                      // of a beacon: header, clock, interval, capability
constexpr int KICK_HEAD = 26;                 // of a disconnect frame: header and reason
constexpr int STRENGTHS = 8;                  // last strengths of a sender, for the middle one
constexpr int WAVES = 8;                      // raw wave samples waiting for our task
constexpr int CARRIERS = 52;                  // -26..-1 and 1..26 of the old training field
constexpr int OWNS = 4;                       // own access points that the Pi can name
constexpr uint32_t FORGET_MS = 300000;        // not heard for 5 minutes: gone
constexpr uint32_t STALE_KICK_MS = 10000;     // an older disconnect frame makes room first
constexpr uint32_t WATCH_MS = 3000;           // after a disconnect frame that access point's ...
constexpr uint32_t WATCH_STEP_MS = 250;       // ... beacons are kept, four a second
constexpr int BURST = 5;                      // so many disconnect frames within ...
constexpr uint32_t BURST_MS = 10000;          // ... this time: something is going on
constexpr uint8_t PER_MS = 8;                 // frames looked at in one millisecond
constexpr uint32_t JUMP_US = 20000;           // a clock that is off by more is another clock
// The waves of everybody, only with `guard waves on`: a line for each settled place.
constexpr int LINES = POINTS + STATIONS;      // its number: access points first, then devices
constexpr uint8_t NOBODY = 255;
constexpr int EARLY = 12;                     // waves whose frame has not come yet: the driver ...
                                              // ... hands over 8 frames at once at most
constexpr int READY = 32;                     // samples waiting for our task
constexpr uint32_t STEP_MS = 30;              // between two samples of a line, of each of two sorts
constexpr int BEAMS = 3;                      // so many lines may have more samples, ...
constexpr uint32_t BEAM_STEP_MS = 8;          // ... with this between two of them: a hundred a
                                              // second come through also when they are not even
constexpr int32_t ANSWER_FROM_US = -40, ANSWER_UNTIL_US = 75;     // see Crowd::answers()
constexpr int8_t SURE = 4, MOST_VOTES = 8;    // of the votes about the time stamps

GUARD_TINY void fence() { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

// The age of something, for our task: what the callback notes while we reckon is newer than
// our `now` and 0 old, not 49 days.
inline uint32_t since(uint32_t now, uint32_t then) {
  const uint32_t age = now - then;
  return age > 0x7fffffff ? 0 : age;
}

typedef uint32_t __attribute__((may_alias)) Word;

// The same record, but its address stands ready in a register: the compiler would work it out again
// from the start of all the tables for every single field, which is a third more code.
template <class T> GUARD_TINY T& here(T& record) {
  T* at = &record;
  __asm__("" : "+r"(at));
  return *at;
}

template <class T> struct Slot {
  uint32_t ver;
  T v;
  GUARD_TINY void open() { step(); fence(); }
  GUARD_TINY void close() { fence(); step(); }
  GUARD_TINY void step() { __atomic_store_n(&ver, ver + 1, __ATOMIC_RELAXED); }
  // For the reader. False: it is being written all the time (cannot happen on one core).
  // The race is wanted, the version settles it: so the race finder of the tests looks away.
  __attribute__((no_sanitize("thread"))) bool copy(T& out) const {
    static_assert(sizeof(T) % 4 == 0 && alignof(T) == 4, "copied word by word");
    for (int i = 0; i < 8; i++) {
      const uint32_t before = __atomic_load_n(&ver, __ATOMIC_RELAXED);
      fence();
      if (before & 1) continue;
      const volatile Word* from = reinterpret_cast<const volatile Word*>(&v);
      Word* to = reinterpret_cast<Word*>(&out);
      for (size_t k = 0; k < sizeof(T) / 4; k++) to[k] = from[k];
      fence();
      if (__atomic_load_n(&ver, __ATOMIC_RELAXED) == before) return true;
    }
    return false;
  }
};

struct Rx {                    // what the callback knows of one frame
  const uint8_t* b;            // the frame; `len` bytes may be read, not one more
  uint32_t ms;                 // ticks
  uint32_t us;                 // the radio's own time stamp
  uint16_t len;                // without the check sum at the end
  int8_t rssi;
  uint8_t ch;
  uint8_t speed = 255;         // number in SPEEDS
  uint8_t flags = 0;
};
enum : uint8_t { GROUPED = 1, SHORT_GUARD = 2 };   // sent with others in one piece; 0.4 us of guard

// Half megabits a second: by the driver's number for the old speeds, then the eight of 802.11n with
// 20 MHz. 0: not known (more could not be received here).
constexpr int OLD_SPEEDS = 16, ALL_SPEEDS = 24;
constexpr uint8_t SPEEDS[ALL_SPEEDS] = {2, 4, 11, 22, 0, 4, 11, 22, 96, 48, 24, 12, 108, 72, 36, 18,
                                        13, 26, 39, 52, 78, 104, 117, 130};

// Both kinds of records begin in the same way and have the address in the same place, so that one
// piece of code can look after both tables (struct Place).
struct Station {               // a device that is no access point
  uint8_t gen, flags;          // gen: +1 with every new owner of this place
  uint16_t enc;                // of `n` encrypted data
  uint32_t sign_ms;            // its last sign: a frame it sent, or one an access point sent to it
  uint32_t n;                  // frames it sent
  uint32_t last_ms;            // the last one of them
  int8_t rssi[STRENGTHS];
  uint16_t to, probes;         // frames sent to it; searches of its own
  uint8_t mac[6], bssid[6];
};
enum : uint8_t { BONDED = 1, OWN = 2 };   // it talks to `bssid`; that one is an own one

struct Point {                 // an access point
  uint8_t gen, flags, ch, ssid_len;
  uint32_t last_ms, n;         // its last frame, frames it sent
  uint16_t jumps, iv, iv_new;  // how often its clock jumped; beacon interval; one on trial
  uint8_t head[HEAD];          // its last beacon as received; its address from byte 10 on
  int8_t last_rssi;
  uint8_t iv_votes;
  uint32_t beacons, at_ms;     // beacons heard, arrival of the last one
  uint32_t off_us;             // its clock minus ours, modulo 2^32
  uint32_t kick_ms, kept_ms;   // last disconnect frame in its name; its beacon kept last ...
  uint32_t kept;               // ... and which one that was (value of `beacons`)
  uint8_t ssid[32];
  int8_t rssi[STRENGTHS];      // of its last beacons: slow frames, always sent the same way
};
enum : uint8_t { SEEN_BEACON = 1, OPEN = 2, WATCH = 4, TOLD = 8 };
// WATCH: its next beacons are kept. TOLD: it has said whether it encrypts.

struct __attribute__((may_alias)) Place {     // what is alike in Slot<Station> and Slot<Point>
  uint32_t ver;
  uint8_t gen, flags, other[2];
  uint32_t sign_ms, n;
  uint8_t more[16], mac[6];
};
static_assert(offsetof(Place, mac) == offsetof(Slot<Station>, v) + offsetof(Station, mac) &&
              offsetof(Place, mac) == offsetof(Slot<Point>, v) + offsetof(Point, head) + 10 &&
              offsetof(Place, sign_ms) == offsetof(Slot<Station>, v) + offsetof(Station, sign_ms) &&
              offsetof(Place, sign_ms) == offsetof(Slot<Point>, v) + offsetof(Point, last_ms) &&
              offsetof(Place, n) == offsetof(Slot<Station>, v) + offsetof(Station, n) &&
              offsetof(Place, n) == offsetof(Slot<Point>, v) + offsetof(Point, n), "alike");

struct Table {                 // one of the two, for the code that looks after both
  uint32_t* keys;              // one for each place, 0: empty
  uint8_t* first;              // its first place ...
  uint8_t step;                // ... and the way to the next one
  uint8_t settled, places;     // the newcomers have the places behind the settled ones
  uint8_t last;                // the place found last: frames come in rows from one sender
};

struct Kept {                  // a frame of the proof rings
  uint32_t ms;
  uint16_t nr;                 // counts what was kept: tells the order within one millisecond
  int8_t rssi;
  uint8_t len;                 // 0: empty place
  uint8_t b[HEAD];
};

struct Wave {                  // one wave sample, raw
  uint32_t ms, group;          // group: receiver and kind of frame; only equal ones compare
  int8_t rssi;
  uint8_t pad[3];
  int8_t iq[2 * CARRIERS];
};

struct Sample {                // one wave sample of somebody whose number is known, raw
  uint32_t ms;                 // when its frame was handed to us, ...
  uint32_t us;                 // ... and the radio's own time stamp
  uint16_t group;              // the lowest two bits: how it was recognised (enum below)
  uint8_t line, gen;           // the number, and which owner of that place it was
  int8_t rssi, fft;            // the two gains that the receiver had set for this frame
  uint8_t agc;
  uint8_t rate;                // of the frame, as SPEEDS counts; with MORE it is only here because
                               // more was asked for (Crowd::aim)
  int8_t iq[2 * CARRIERS];
};
// BY_NAME: the frame names its sender. FROM_POINT, FROM_DEVICE: a receipt, which names only its
// receiver. All receipts are sent in the same way, so they are one group. NAMELESS: a receipt for
// an access point from nobody knows whom; `line` is that access point then.
enum : uint8_t { BY_NAME = 0, FROM_POINT = 1, FROM_DEVICE = 2, NAMELESS = 3 };
enum : uint8_t { MORE = 0x80 };                // in Sample::rate

struct Counts {                // they only ever grow, nav_max apart
  uint32_t seen, shed, bad;    // frames that came; of them skipped by the brake, unreadable
  uint32_t evicted;            // places given to somebody else
  uint32_t mgmt, data, ctrl, bytes, beacon, retry, deauth, disassoc, auth, assoc, rts, cts;
  uint32_t nav_us;             // time that RTS and CTS reserved, overlaps once
  uint32_t nav_max;            // the longest single one since the last line, in microseconds
};

struct Follow {                // the followed address
  uint8_t mac[6];
  uint8_t on, pad;
  volatile uint32_t n;
  int8_t v[32];
};

GUARD_TINY uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | p[1] << 8); }
GUARD_TINY uint32_t le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0] | p[1] << 8 | p[2] << 16) | static_cast<uint32_t>(p[3]) << 24;
}

// How long our part in the Wi-Fi task took, in cycles of the processor, since the last report. The
// longest single time says little: an interrupt that falls into it counts as ours. So the mean and
// the number of slow ones are kept, too.
struct Times { uint32_t turn, longest, sum, looked, slow; };
struct Stopwatch {
  Slot<Times> t;                              // written by the Wi-Fi task
  volatile uint32_t turn, slow_from;          // by ours: every report begins anew; slow is ...

  GUARD_FAST void took(uint32_t cycles) {     // ... whatever took so many cycles
    Times& v = t.v;
    t.open();
    if (v.turn != turn) { memset(&v, 0, sizeof(v)); v.turn = turn; }
    if (cycles > v.longest) v.longest = cycles;
    if (!(v.sum >> 31)) {                     // nine seconds of work are enough for a mean
      v.sum += cycles;
      v.looked++;
      if (cycles >= slow_from) v.slow++;
    }
    t.close();
  }
  Times since_report() const {
    Times out;
    return t.copy(out) && out.turn == turn ? out : Times{};
  }
};

inline uint64_t le64(const uint8_t* p) {
  return le32(p) | static_cast<uint64_t>(le32(p + 4)) << 32;
}
GUARD_TINY bool alike(const uint8_t* a, const uint8_t* b) {
  for (int i = 0; i < 6; i++) if (a[i] != b[i]) return false;
  return true;
}
GUARD_FAST inline bool same(const uint8_t* a, const uint8_t* b) { return alike(a, b); }
GUARD_FAST inline bool device(const uint8_t* m) {   // of one device: no group, not zero
  return !(m[0] & 1) && (le32(m) | le16(m + 4));
}

// ---- which frames the driver is asked for ----
// The bits of the driver's filter, and of its second one for control frames.
constexpr uint32_t F_MGMT = 1, F_CTRL = 2, F_DATA = 4, F_MISC = 8, F_MPDU = 16, F_AMPDU = 32;
constexpr uint32_t C_BAR = 1u << 24, C_BA = 1u << 25, C_POLL = 1u << 26, C_RTS = 1u << 27,
                   C_CTS = 1u << 28, C_ACK = 1u << 29, C_END = 1u << 30;
constexpr uint32_t CTRL_OURS = C_BAR | C_BA | C_POLL | C_RTS | C_CTS | C_END;

// The kinds (bit 0 management, 1 control, 2 data) of which the old program's filter has nothing
// at all. Only whole kinds are added, and exactly these are kept from its callback: so it gets
// what the driver would have given it, without our having to imitate the driver.
constexpr uint32_t lacking(uint32_t old) {
  return (old & F_MGMT ? 0u : 1u) | (old & F_CTRL ? 0u : 2u) |
         (old & (F_DATA | F_MPDU | F_AMPDU) ? 0u : 4u);
}
constexpr uint32_t widened(uint32_t old, bool data = true) {
  return old | (lacking(old) & 1 ? F_MGMT : 0) | (lacking(old) & 2 ? F_CTRL : 0) |
         (lacking(old) & 4 && data ? F_DATA : 0);
}
// While waves are measured the data frames stay away but for a while at the beginning, and a
// moment now and then: then the board learns which device talks to which access point, more it does
// not need them for. The chip writes what it receives into the memory by itself. Twice on 27 Dec 2026
// a whole piece of the old program's memory was written over while waves were on, and the board
// fell; other people's boards of this kind stopped falling when they took no data frames any more.
constexpr uint32_t LEARN_FIRST_MS = 10000, LEARN_EVERY_MS = 120000, LEARN_MS = 3000;
constexpr bool learns(uint32_t since_ms) {    // since the waves began
  return since_ms < LEARN_FIRST_MS || since_ms % LEARN_EVERY_MS < LEARN_MS;
}
// So long after a restart waves are refused, by the number of crashes in the last hour.
constexpr uint32_t rest_after(uint32_t crashes) {
  return crashes == 0 ? 0 : crashes == 1 ? 60000 : crashes == 2 ? 600000 : 3600000;
}
// Acknowledgements are a third of all frames and name no sender: only for the waves.
constexpr uint32_t widened_ctrl(uint32_t old, uint32_t old_ctrl, bool waves) {
  return old & F_CTRL ? old_ctrl : CTRL_OURS | (waves ? C_ACK : 0);
}
// The kinds that come completely with these filters: only their numbers may be told.
constexpr uint32_t complete(uint32_t filter, uint32_t ctrl) {
  return (filter & F_MGMT ? 1u : 0u) |
         (filter & F_CTRL && (ctrl & CTRL_OURS) == CTRL_OURS ? 2u : 0u) |
         (filter & F_DATA || (filter & F_MPDU && filter & F_AMPDU) ? 4u : 0u);
}

// The strengths of the carriers -26..-1 and 1..26 out of the driver's 64 pairs, which come in the
// order 0..31, -32..-1.
GUARD_FAST inline void carriers(int8_t* to, const int8_t* iq, bool first_word_invalid) {
  memcpy(to, iq + 2 * 38, CARRIERS);
  memcpy(to + CARRIERS, iq + 2, CARRIERS);
  if (first_word_invalid) memcpy(to + CARRIERS, iq + 4, 2);   // 0 and 1 are spoilt then
}

// The waves of everybody: the part of the Wi-Fi task. Exists only while they are asked for.
//
// The driver hands over the wave of a frame before the frame itself, and for all frames that it
// found waiting at once the waves of all come before the first frame (read in the library:
// wdevProcessRxSucDataAll calls the one and only puts the other into its queue). So a wave waits
// here until its frame comes, which has the same time stamp; then it is known whose it is.
struct Crowd {
  struct Early {
    uint32_t us;
    int8_t rssi, fft;
    uint8_t agc, waits;
    int8_t iq[2 * CARRIERS];
  };
  struct Before {              // the last frame that was looked at
    uint32_t us, air;          // its time stamp; how long it was on the air, 0: not known
    uint8_t answer;            // the kind of receipt that it asks for, 0: none
    uint8_t by[6], to[6];
  };
  // What only the real board can show: how it goes, for the one who looks into it.
  struct Tally {
    uint32_t waves, broken;    // waves that came; of them from frames with a damaged end
    uint32_t met;              // waves whose frame came after them
    uint32_t receipts;         // of these: receipts, ...
    uint32_t answers, bonds;   // ... known by the frame before, known by the device's access point
    uint32_t named;            // waves of somebody who has a number
  } tally;
  volatile uint32_t samples;   // put into `ready` so far
  Before before;
  uint8_t next, pad;
  uint8_t speeds[ALL_SPEEDS];  // a copy: the constants lie in the flash
  uint8_t beam[LINES];         // 1 to BEAMS: more samples of this line; written by our task
  uint32_t last_ms[3][LINES];  // the last sample of each line: receipts, others, nameless ones
  uint32_t beam_ms[3][BEAMS + 1];                             // the same with those in between
  Early early[EARLY];
  Slot<Sample> ready[READY];

  void begin(uint32_t now) {   // our task, before the callback knows of it
    memset(static_cast<void*>(this), 0, sizeof(*this));
    memcpy(speeds, SPEEDS, sizeof(speeds));
    for (auto& sort : last_ms) for (uint32_t& ms : sort) ms = now - STEP_MS;
  }
  // Our task, at any time: these lines, and no others, may have more samples.
  void aim(const uint8_t* line, int many) {
    memset(beam, 0, sizeof(beam));
    for (int k = 0; k < many && k < BEAMS; k++)
      if (line[k] < LINES) beam[line[k]] = static_cast<uint8_t>(k + 1);
  }
  GUARD_FAST void wave(uint32_t us, int8_t rssi, const int8_t* iq, int bytes, bool spoilt_first,
                       uint8_t agc = 0, int8_t fft = 0) {
    if (bytes < 128) return;
    tally.waves++;
    Early& e = here(early[next]);
    next = static_cast<uint8_t>(next + 1 == EARLY ? 0 : next + 1);
    e.us = us;
    e.rssi = rssi;
    e.agc = agc;
    e.fft = fft;
    e.waits = 1;
    carriers(e.iq, iq, spoilt_first);
  }
  GUARD_FAST Early* of(uint32_t us) {
    for (Early& e : early) if (e.us == us && e.waits) { e.waits = 0; return &e; }
    return nullptr;
  }
  // How long a frame was on the air, in microseconds.
  GUARD_FAST uint32_t air(const Rx& r) const {
    const uint32_t speed = r.speed < ALL_SPEEDS && !(r.flags & GROUPED) ? speeds[r.speed] : 0;
    if (!speed) return 0;
    const uint32_t bits = (r.len + 4u) * 8;
    if (r.speed < 8) return (r.speed < 4 ? 192 : 96) + (2 * bits + speed - 1) / speed;
    const uint32_t us = 4 * ((22 + bits + 2 * speed - 1) / (2 * speed));      // whole symbols
    return r.speed < OLD_SPEEDS ? 20 + us : 36 + us - (r.flags & SHORT_GUARD ? us / 10 : 0);
  }
  // Is this time stamp that of the receipt which the frame before has asked for? It begins 16 us
  // after the end of that frame. If nobody answers, the next receipt for the same sender can come
  // 100 us after it at the earliest: he waits for a while, sends again, and that is answered.
  // `stamps`: what was learned about the time stamps, see learn().
  GUARD_FAST bool answers(uint32_t us, int stamps) const {
    const uint32_t lead = stamps > 0 ? before.air : 0;
    const int32_t late = static_cast<int32_t>(us - before.us - lead);
    return (stamps <= -SURE || (stamps >= SURE && lead)) && late >= ANSWER_FROM_US &&
           late <= ANSWER_UNTIL_US;
  }
  // Is a frame stamped at its beginning or at its end? The driver's papers do not say it, and it
  // decides when a receipt is due. So the frames themselves tell it, because two that we could read
  // were never on the air at once: with stamps of the beginning the next one cannot come before
  // the last one was over, with stamps of the end not sooner than it takes itself. One slow beacon
  // beside any other frame is a vote; 250 us are left over for whatever a stamp may be off.
  GUARD_FAST void learn(uint32_t us, uint32_t its_air, int8_t& stamps) const {
    const uint32_t gap = us - before.us + 250;
    if (gap < before.air && stamps > -MOST_VOTES) stamps--;
    if (gap < its_air && stamps < MOST_VOTES) stamps++;
  }
  // Of the nameless ones one in each millisecond for each access point: a busy one cannot take all
  // the places here. How many of them go out is decided later.
  GUARD_FAST void take(const Early& e, int line, uint8_t gen, uint32_t group, const Rx& r) {
    const uint32_t ms = r.ms;
    const bool nameless = (group & 3) == NAMELESS;
    const int sort = nameless ? 2 : (group & 3) == BY_NAME, ray = nameless ? 0 : beam[line];
    uint32_t& last = last_ms[sort][line];
    const bool more = ms - last < (nameless ? 1 : STEP_MS);
    if (more && (!ray || ms - beam_ms[sort][ray] < BEAM_STEP_MS)) return;
    if (!more) last = ms;
    beam_ms[sort][ray] = ms;                  // [0] belongs to all the others, nobody reads it
    Slot<Sample>& s = here(ready[samples % READY]);
    s.open();
    s.v.ms = ms;
    s.v.us = e.us;
    s.v.group = static_cast<uint16_t>(group);
    s.v.line = static_cast<uint8_t>(line);
    s.v.gen = gen;
    s.v.rssi = e.rssi;
    s.v.agc = e.agc;
    s.v.fft = e.fft;
    s.v.rate = static_cast<uint8_t>((r.speed & ~MORE) | (more ? MORE : 0));
    memcpy(s.v.iq, e.iq, sizeof(s.v.iq));
    s.close();
    samples = samples + 1;
  }
};

class Radio {
 public:
  // --- written by the Wi-Fi task only ---
  // The small things first: what lies near the beginning is reached with shorter instructions.
  Counts c;
  uint32_t salt;                              // random, odd: nobody can invent equal keys
  volatile uint32_t at_ms;                    // when the last frame came, and on which channel
  volatile uint8_t ch;
  uint8_t budget;                             // the brake
  uint32_t budget_ms;
  uint32_t kicks, beacons;                    // kept so far
  volatile uint32_t bursts;                   // grows with every kept frame of a burst
  volatile uint32_t waves;
  uint32_t wave_ms;
  int8_t stamps;                              // above 0: of a frame's beginning, below: of its end
  // --- set by our task while the callback stands aside ---
  Crowd* crowd;                               // the waves of everybody, or null
  Follow follow;
  uint8_t wave_on, wave_from[6];
  uint8_t owns, own[OWNS][6];                 // the own access points, named by the Pi
  // --- set by our task at any time ---
  volatile uint8_t frozen;                    // the rings are being sent: they stay as they are
  volatile uint8_t left_turn;                 // our task turns it, then counts the other half
  volatile uint32_t nav_turn;                 // nav_max begins anew
  // --- the tables: the Wi-Fi task again ---
  uint32_t skey[STATION_PLACES], pkey[POINT_PLACES];   // 0: empty place
  uint32_t left[2][32];                       // who had no place: one bit for each address
  Slot<Station> st[STATION_PLACES];
  Slot<Point> ap[POINT_PLACES];
  Slot<Kept> kick[KEPT], beacon[KEPT];        // disconnect frames; beacons beside them
  Slot<Wave> wave[WAVES];

  void clear(uint32_t random) {
    memset(static_cast<void*>(this), 0, sizeof(*this));
    salt = random | 1;
    stations = {skey, reinterpret_cast<uint8_t*>(st), sizeof(st[0]), STATIONS, STATION_PLACES, 0};
    points = {pkey, reinterpret_cast<uint8_t*>(ap), sizeof(ap[0]), POINTS, POINT_PLACES, 0};
  }
  GUARD_FAST uint32_t key(const uint8_t* m) const {
    const uint32_t k = le32(m + 2) + le16(m) * salt;
    return k ? k : 1;
  }

  // One received frame. kind: 0 management, 1 control, 2 data (as the driver says).
  __attribute__((noinline)) GUARD_FAST void frame(int kind, const Rx& r) {
    c.seen++;
    at_ms = r.ms;
    ch = r.ch;
    if (!(c.seen & 15)) forget_one(r.ms);
    if (budget_ms != r.ms) { budget_ms = r.ms; budget = crowd ? 2 * PER_MS : PER_MS; }
    if (!budget) { c.shed++; return; }
    budget--;
    const uint8_t* b = r.b;
    if (r.len < 10 || kind > 2 || (b[0] & 15) != kind << 2) { c.bad++; return; }
    const int sub = b[0] >> 4;
    if (kind == 1) {
      control(sub, r);
    } else {
      if (r.len < 24 || !device(b + 10)) { c.bad++; return; }
      c.bytes += r.len + 4u;
      if (b[1] & 0x08) c.retry++;
      followed(b + 10, r);
      if (kind == 0) management(sub, r); else data(sub, r);
    }
    if (crowd) whose(kind, sub, r);           // now everybody in it has his place
  }

  // One wave sample. h: the frame, sig: its length with check sum; iq: 64 pairs in the order
  // 0..31, -32..-1. An acknowledgement names only its receiver: it was sent by the access point
  // which that device talks to. Those come also from routers whose data cannot be read here.
  GUARD_FAST void waves_in(const uint8_t* h, int sig, uint8_t mode, int8_t rssi, uint32_t ms,
                           const int8_t* iq, int bytes, bool first_word_invalid) {
    if (!wave_on || bytes < 128 || sig < 14 || ms - wave_ms < 20) return;
    const int type = h[0] >> 2 & 3, sub = h[0] >> 4;
    if (type == 1 && (sub == 12 || sub == 13)) {
      const int i = find(stations, h + 4);
      if (i < 0 || !(st[i].v.flags & BONDED) || !same(st[i].v.bssid, wave_from)) return;
    } else {
      if (sig < 20) return;
      uint8_t ta[6];
      memcpy(ta, h + 10, 6);
      ta[0] &= 0xFE;
      if (!same(ta, wave_from)) return;
    }
    wave_ms = ms;
    Slot<Wave>& s = here(wave[waves % WAVES]);
    s.open();
    s.v.ms = ms;
    s.v.rssi = rssi;
    s.v.group = key(h + 4) * 2654435761u ^
                static_cast<uint32_t>(mode << 6 | type << 4 | (type == 2 ? 0 : sub));
    carriers(s.v.iq, iq, first_word_invalid);
    s.close();
    waves = waves + 1;
  }

  // --- for our task ---
  // The counters now. nav_max is 0 when nothing was reserved since it began anew.
  Counts counts() const {
    Counts out = c;
    if (nav_seen != nav_turn) out.nav_max = 0;
    return out;
  }
  // Only while the callback stands aside: an own access point, the oldest one makes room.
  void name_own(const uint8_t* mac) {
    if (mine(mac)) return;
    if (owns == OWNS) memmove(own[0], own[1], sizeof(own) - 6); else owns++;
    memcpy(own[owns - 1], mac, 6);
    for (Slot<Station>& s : st) {
      if (!(s.v.flags & BONDED)) continue;
      s.open();
      s.v.flags = mine(s.v.bssid) ? BONDED | OWN : BONDED;
      s.close();
    }
  }
  GUARD_FAST bool mine(const uint8_t* b) const {
    for (int i = 0; i < owns; i++) if (alike(own[i], b)) return true;
    return false;
  }
  // The place of an access point, -1 for none. Without the writer's short cut.
  int point_of(const uint8_t* mac) const {
    const uint32_t k = key(mac);
    for (int i = 0; i < POINT_PLACES; i++) if (pkey[i] == k) return i;
    return -1;
  }

 private:
  uint32_t nav_end, nav_seen;
  Table stations, points;
  uint8_t turn;
  struct Beside {                             // what is needed quickly of place i of the rings
    uint32_t from, to;                        // disconnect frame: keys of sender and receiver
    uint32_t beacon_from;                     // beacon: key of its sender, ...
    uint8_t named;                            // ... and how many disconnect frames that one has
    uint8_t pair;                             // disconnect frame: the number of (from, to)
    uint8_t has;                              // how many frames the pair with the number i has
    uint8_t pad;
  } beside[KEPT];
  uint32_t lately[BURST - 1];

  GUARD_TINY static Place& place(const Table& t, int i) {
    return *reinterpret_cast<Place*>(t.first + i * t.step);
  }
  // The place of an address, -1 for none. The one found last is tried first.
  GUARD_FAST int find(Table& t, const uint8_t* m) const {
    const uint32_t k = key(m), *next = t.keys, *const end = next + t.places;
    for (const uint32_t* at = next + t.last;; at = next++) {
      if (*at == k) {
        const int i = static_cast<int>(at - t.keys);
        if (same(place(t, i).mac, m)) return t.last = static_cast<uint8_t>(i);
      }
      if (next == end) return -1;
    }
  }
  // One place after the other is emptied when its time is over, so that no age ever becomes
  // longer than the clock can tell.
  GUARD_FAST void forget_one(uint32_t now) {
    if (++turn == STATION_PLACES + POINT_PLACES + 2 * KEPT) turn = 0;
    int i = turn;
    Table* t = &stations;
    if (i >= STATION_PLACES) { i -= STATION_PLACES; t = &points; }
    if (i < t->places) {
      if (now - place(*t, i).sign_ms > FORGET_MS) t->keys[i] = 0;
      return;
    }
    i -= POINT_PLACES;
    Slot<Kept>& k = here(i < KEPT ? kick[i] : beacon[i - KEPT]);
    if (frozen || !k.v.len || now - k.v.ms <= 0x7fffffff) return;
    if (i < KEPT) drop_kick(i); else empty(k);
  }

  // ---- a place gets another owner ----
  // Whoever is still in it is noted as left out: devices, by one bit for each address.
  GUARD_FAST void part_with(const Table& t, int i, uint32_t now) {
    const Place& p = place(t, i);
    if (!t.keys[i] || now - p.sign_ms >= FORGET_MS) return;
    c.evicted++;
    if (&t != &stations) return;
    const uint32_t h = (le32(p.mac + 2) ^ le16(p.mac)) * 2654435761u >> 22;
    left[left_turn & 1][h >> 5] |= 1u << (h & 31);
  }
  // The record becomes the one of `from`, or empty but for the address `mac`. Only `gen`, the
  // number of its owners, goes on.
  GUARD_FAST static void renew(Place& p, const Place* from, const uint8_t* mac, int step) {
    const size_t bytes = static_cast<size_t>(step) - sizeof(p.ver);
    Word& ver = *reinterpret_cast<Word*>(&p.ver);
    ver = ver + 1;
    fence();
    const uint8_t gen = p.gen;
    if (from) memcpy(&p.gen, &from->gen, bytes); else memset(&p.gen, 0, bytes);
    if (mac) memcpy(p.mac, mac, 6);
    p.gen = static_cast<uint8_t>(gen + 1);
    fence();
    ver = ver + 1;
  }
  // A place among the newcomers: a free one, or that of the one who was silent for longest.
  GUARD_FAST int fresh(Table& t, const uint8_t* m, uint32_t now) {
    int at = 0;
    uint32_t oldest = 0;
    for (int i = t.settled; i < t.places; i++) {
      const uint32_t a = t.keys[i] ? now - place(t, i).sign_ms : 0xffffffff;
      if (a >= oldest) { oldest = a; at = i; }
      if (!t.keys[i]) break;
    }
    part_with(t, at, now);
    renew(place(t, at), nullptr, m, t.step);
    t.keys[at] = key(m);
    return at;
  }
  // The newcomer in place `i` settles if there is room; where it is afterwards. A place among the
  // settled can be given away when its owner was silent for long enough: a device that talks to an
  // access point for 120 s, another one for 30 s; an access point that was heard less than ten
  // times for 5 s, the others for a minute. (Nobody may be asked to be heard ten times among the
  // newcomers first: access points speak in turn, so nine of them would push each other out of
  // eight places for ever.) Who belongs to the own network stays as long as it is remembered at
  // all, and for a new one of it the oldest stranger goes.
  GUARD_FAST int settle(Table& t, int i, uint32_t now) {
    if (i < t.settled) return i;
    const bool device = &t == &stations;
    Place& p = place(t, i);
    const bool me = device ? p.flags & OWN : mine(p.mac);
    int at = -1;
    uint32_t worst = 0;
    for (int k = 0; k < t.settled; k++) {
      const Place& q = place(t, k);
      const uint32_t a = now - q.sign_ms;
      if (!t.keys[k] || (device && a > FORGET_MS)) { at = k; break; }
      const uint32_t limit = me ? 0 : device ? (q.flags & BONDED ? 120000 : 30000)
                                             : q.n < 10 ? 5000 : 60000;
      if (a < limit || a - limit < worst || (device ? q.flags & OWN : mine(q.mac))) continue;
      worst = a - limit;
      at = k;
    }
    if (at < 0) return i;
    part_with(t, at, now);
    renew(place(t, at), &p, nullptr, t.step);
    renew(p, nullptr, nullptr, t.step);
    t.keys[at] = t.keys[i];
    t.keys[i] = 0;
    return t.last = static_cast<uint8_t>(at);
  }

  // ---- devices and access points ----
  GUARD_FAST void join(Station& s, const uint8_t* bssid) const {
    if ((s.flags & BONDED) && same(s.bssid, bssid)) return;
    memcpy(s.bssid, bssid, 6);
    s.flags = mine(bssid) ? BONDED | OWN : BONDED;
  }
  // A sign of the device `m`: a frame that it sent, or one that an access point sent TO it.
  enum : uint8_t { PLAIN, ENCRYPTED, PROBE, TO };
  GUARD_FAST void station(const uint8_t* m, const uint8_t* bssid, uint8_t what, const Rx& r) {
    int i = find(stations, m);
    if (i < 0) i = fresh(stations, m, r.ms);
    Slot<Station>& s = here(st[i]);
    s.open();
    s.v.sign_ms = r.ms;
    if (what == TO) {
      s.v.to++;
    } else {
      s.v.last_ms = r.ms;
      s.v.rssi[s.v.n % STRENGTHS] = r.rssi;
      s.v.n++;
      if (what == ENCRYPTED) s.v.enc++;
      if (what == PROBE) s.v.probes++;
    }
    if (bssid) join(s.v, bssid);
    s.close();
    // Settles with its third sign, if there is room; else it asks again with every sixteenth,
    // because looking through all places is the longest work of the callback.
    const uint32_t signs = s.v.n + s.v.to;
    if (signs == 3 || (signs > 3 && !(signs & 15))) settle(stations, i, r.ms);
  }
  GUARD_FAST int point(const uint8_t* m, const Rx& r) {       // it settles at once
    int i = find(points, m);
    if (i < 0) i = fresh(points, m, r.ms);
    Slot<Point>& p = here(ap[i]);
    p.open();
    p.v.last_ms = r.ms;
    p.v.last_rssi = r.rssi;
    p.v.n++;
    p.close();
    return settle(points, i, r.ms);
  }
  GUARD_FAST void followed(const uint8_t* m, const Rx& r) {
    if (!follow.on || !same(m, follow.mac)) return;
    follow.v[follow.n % sizeof(follow.v)] = r.rssi;
    fence();
    follow.n = follow.n + 1;
  }

  // ---- the proof rings ----
  GUARD_FAST static void put(Slot<Kept>& k, uint32_t nr, uint32_t ms, int8_t rssi,
                             const uint8_t* b, int len) {
    k.open();
    k.v.ms = ms;
    k.v.nr = static_cast<uint16_t>(nr);
    k.v.rssi = rssi;
    k.v.len = static_cast<uint8_t>(len);
    memcpy(k.v.b, b, static_cast<size_t>(len));
    k.close();
  }
  GUARD_FAST static void empty(Slot<Kept>& k) { k.open(); k.v.len = 0; k.close(); }
  GUARD_FAST void drop_kick(int i) {
    beside[beside[i].pair].has--;
    recount(beside[i].from, -1);
    empty(kick[i]);
  }
  // The sender `from` has one disconnect frame more, or less.
  GUARD_FAST void recount(uint32_t from, int more) {
    for (Beside& k : beside)
      if (k.beacon_from == from) k.named = static_cast<uint8_t>(k.named + more);
  }
  // How old a kept frame is, counted in frames of its ring.
  GUARD_TINY static uint32_t behind(uint32_t kept, const Kept& k) {
    return static_cast<uint16_t>(kept - k.nr);
  }
  static constexpr uint32_t FREE = 0x20000, SPARE = 0x10000;    // more than any behind()
  // The access points here send so many disconnect frames that "the last 32" would cover less
  // than a second, and a forger who stopped a second ago would be gone. So the oldest frame of
  // the pair (sender, receiver) that has the most of them makes room.
  GUARD_FAST void keep_kick(const Rx& r) {
    const uint8_t* b = r.b;
    const uint32_t from = key(b + 10), to = key(b + 4);
    int pair = -1, at = 0;
    uint32_t far = 0;
    for (int i = 0; i < KEPT; i++) {
      const Kept& k = here(kick[i].v);
      uint32_t a = FREE;                      // the first free place, else the oldest frame
      if (k.len) {
        a = behind(kicks, k);
        const Beside& it = here(beside[i]);
        if (it.from == from && it.to == to) {
          pair = it.pair;
          // The radio repeats an unanswered frame, with the same number: that is no new one.
          if ((b[1] & 0x08) && le16(k.b + 22) == le16(b + 22)) return;
        }
      }
      if (a > far) { far = a; at = i; }
    }
    if (far != FREE) {
      if (r.ms - kick[at].v.ms <= STALE_KICK_MS) {
        far = 0;
        for (int i = 0; i < KEPT; i++) {
          const int its = beside[i].pair, has = beside[its].has + (its == pair);
          const uint32_t a = static_cast<uint32_t>(has) << 16 | behind(kicks, kick[i].v);
          if (a > far) { far = a; at = i; }
        }
      }
      drop_kick(at);
    }
    if (pair < 0) for (pair = 0; beside[pair].has;) pair++;   // 31 frames: one of 32 is free
    beside[pair].has++;
    Beside& its = here(beside[at]);
    its.pair = static_cast<uint8_t>(pair);
    its.from = from;
    its.to = to;
    recount(from, 1);
    put(kick[at], kicks, r.ms, r.rssi, b, r.len < KICK_HEAD ? r.len : KICK_HEAD);
    uint32_t& before = lately[kicks % (BURST - 1)];
    if (kicks >= BURST - 1 && r.ms - before <= BURST_MS) bursts = bursts + 1;
    before = r.ms;
    kicks++;
  }
  // The oldest beacon of somebody without a disconnect frame makes room, else the oldest.
  GUARD_FAST void keep_beacon(uint32_t ms, int8_t rssi, const uint8_t* b) {
    const uint32_t from = key(b + 10);
    int at = 0, named = 0;
    uint32_t far = 0;
    for (int i = 0; i < KEPT; i++) {
      const Beside& it = here(beside[i]);
      if (kick[i].v.len && it.from == from) named++;
      const Kept& k = here(beacon[i].v);
      const uint32_t a = !k.len ? FREE : behind(beacons, k) + (it.named ? 0 : SPARE);
      if (a > far) { far = a; at = i; }
    }
    if (far < SPARE && !named) return;        // it is the spare one itself
    put(beacon[at], beacons, ms, rssi, b, HEAD);
    beside[at].beacon_from = from;
    beside[at].named = static_cast<uint8_t>(named);
    beacons++;
  }
  GUARD_FAST void disconnect(const Rx& r) {
    if (frozen) return;
    keep_kick(r);
    const int i = find(points, r.b + 10);
    if (i < 0) return;
    Slot<Point>& p = here(ap[i]);
    const bool fresh = (p.v.flags & SEEN_BEACON) && r.ms - p.v.at_ms < 5000 &&
                       p.v.kept != p.v.beacons;
    if (fresh) keep_beacon(p.v.at_ms, p.v.rssi[(p.v.beacons - 1) % STRENGTHS], p.v.head);
    p.open();
    p.v.kick_ms = r.ms;
    p.v.flags |= WATCH;
    if (fresh) { p.v.kept_ms = p.v.at_ms; p.v.kept = p.v.beacons; }
    p.close();
  }

  // ---- the kinds of frames ----
  // What a beacon or the answer to a search tells about the access point in place `i`.
  GUARD_FAST void beacon_in(int i, bool is_beacon, const Rx& r) {
    const uint8_t* b = r.b;
    Slot<Point>& s = here(ap[i]);
    Point& p = s.v;
    s.open();
    if (is_beacon) {
      const uint32_t off = le32(b + 24) - r.ms * 1000u, moved = off - p.off_us;
      if ((p.flags & SEEN_BEACON) && moved + JUMP_US > 2 * JUMP_US) p.jumps++;
      p.off_us = off;
      p.rssi[p.beacons % STRENGTHS] = r.rssi;
      p.beacons++;
      p.at_ms = r.ms;
      memcpy(p.head, b, HEAD);
      interval(p, le16(b + 32));
      p.flags |= SEEN_BEACON;
    }
    p.flags = static_cast<uint8_t>((p.flags & ~OPEN) | TOLD | (b[34] & 0x10 ? 0 : OPEN));
    if (!p.ch) p.ch = r.ch;
    fields(p, b, r.len);
    if (p.flags & WATCH && r.ms - p.kick_ms >= WATCH_MS) p.flags &= static_cast<uint8_t>(~WATCH);
    const bool keep = is_beacon && !frozen && p.flags & WATCH &&
                      (!p.kept || r.ms - p.kept_ms >= WATCH_STEP_MS);
    if (keep) { p.kept_ms = r.ms; p.kept = p.beacons; }
    s.close();
    if (keep) keep_beacon(r.ms, r.rssi, b);
  }
  // Another interval counts after three beacons in a row: one forged one must not change it.
  GUARD_FAST static void interval(Point& p, uint16_t iv) {
    if (iv == p.iv || iv < 20 || iv > 1000) { p.iv_votes = 0; return; }
    if (iv != p.iv_new) { p.iv_new = iv; p.iv_votes = 0; }
    if (!p.iv || ++p.iv_votes >= 3) { p.iv = iv; p.iv_votes = 0; }
  }
  // Its name and its channel are among the first fields.
  GUARD_FAST static void fields(Point& p, const uint8_t* b, int len) {
    int at = HEAD;
    for (int k = 0; k < 6 && at + 2 <= len; k++) {
      const int id = b[at], l = b[at + 1];
      if (at + 2 + l > len) return;
      const uint8_t* body = b + at + 2;
      if (id == 0 && l > 0 && l <= 32 && body[0]) {           // zeros: a hidden name
        memcpy(p.ssid, body, static_cast<size_t>(l));
        p.ssid_len = static_cast<uint8_t>(l);
      }
      if (id == 3 && l == 1) {
        if (body[0] >= 1 && body[0] <= 14) p.ch = body[0];
        return;
      }
      at += 2 + l;
    }
  }
  GUARD_FAST void management(int sub, const Rx& r) {
    const uint8_t *b = r.b, *by = b + 10, *of = b + 16;
    c.mgmt++;
    if (sub == 8 || sub == 5) {
      if (sub == 8) c.beacon++;
      if (r.len < HEAD) c.bad++; else beacon_in(point(by, r), sub == 8, r);
      return;
    }
    if (sub == 10) c.disassoc++;
    if (sub == 12) c.deauth++;
    if (sub == 11) c.auth++;
    if (sub < 4) c.assoc++;
    if (sub == 1 || sub == 3 || same(by, of) || find(points, by) >= 0) {
      point(by, r);
    } else {
      // Who wants to join, or talks to an access point that is known: that is its own one.
      const bool joins = (sub == 0 || sub == 2 || sub == 11 || sub == 13) && find(points, of) >= 0;
      station(by, joins ? of : nullptr, sub == 4 ? PROBE : PLAIN, r);
    }
    if (sub == 10 || sub == 12) disconnect(r);                // now its sender has a place
  }
  GUARD_FAST void data(int sub, const Rx& r) {
    const uint8_t *b = r.b, *to = b + 4, *by = b + 10;
    c.data++;
    const uint8_t what = !(sub & 4) && (b[1] & 0x40) ? ENCRYPTED : PLAIN;   // 4: no contents
    const int way = b[1] & 3;
    if (way == 1) {                                           // to an access point
      station(by, device(to) ? to : nullptr, what, r);
    } else if (way == 2) {                                    // from an access point
      point(by, r);
      if (device(to)) station(to, by, TO, r);
    } else if (find(points, by) >= 0) {
      point(by, r);
    } else {
      station(by, nullptr, what, r);
    }
  }
  GUARD_TINY uint32_t still(uint32_t us) const {   // what is left of the reserved time
    const uint32_t rest = nav_end - us;
    return rest <= 0x7fff ? rest : 0;         // more cannot be: it is long over
  }
  GUARD_FAST void reserve(uint16_t dur, uint32_t us) {        // the union of the reserved times
    if (dur & 0x8000) return;                 // that is no time
    if (nav_seen != nav_turn) { nav_seen = nav_turn; c.nav_max = 0; }
    if (dur > c.nav_max) c.nav_max = dur;
    const uint32_t rest = still(us);
    if (dur <= rest) return;
    c.nav_us += dur - rest;
    nav_end = us + dur;
  }

  // ---- the waves of everybody ----
  // The number of an address, NOBODY for one without a settled place.
  GUARD_TINY int number_of(const uint8_t* m) {
    int i = find(points, m);
    if (i >= 0) return i < POINTS ? i : NOBODY;
    i = find(stations, m);
    return i >= 0 && i < STATIONS ? POINTS + i : NOBODY;
  }
  // Who has sent this receipt, null: nobody knows. It names only its receiver `to`. When the frame
  // before came from him and asked for one, and this is it by the time, the receiver of that frame
  // has sent it, whoever he is. Else a device's receipts come from its access point (the frame
  // before may have been too fast to be read here); but not when the device has just talked to
  // somebody else, and not when it is an access point itself: a repeater can have one address for
  // both sides, and then its own devices answer it as well.
  GUARD_TINY const uint8_t* sender_of(int sub, const uint8_t* to, uint32_t us) {
    Crowd& w = here(*crowd);
    const bool his = w.before.answer == sub && same(w.before.by, to);
    if (his && w.answers(us, stamps)) { w.tally.answers++; return w.before.to; }
    const int i = sub == 13 && find(points, to) < 0 ? find(stations, to) : -1;
    if (i < 0) return nullptr;
    const Station& s = here(st[i].v);
    if (!(s.flags & BONDED) || (his && !same(w.before.to, s.bssid))) return nullptr;
    w.tally.bonds++;
    return s.bssid;
  }
  // Does it ask its receiver for a receipt, and for which one? ACK 13, CTS 12.
  GUARD_FAST static uint8_t asks(int kind, int sub, const Rx& r) {
    const uint8_t* b = r.b;
    if (!device(b + 4)) return 0;             // a group: nobody answers
    if (kind == 1) return sub == 11 ? 12 : sub == 10 ? 13 : 0;                // RTS, PS-Poll
    if (kind == 0) return sub == 14 ? 0 : 13;
    if (r.flags & GROUPED) return 0;          // answered by a receipt that names its sender
    const int at = (b[1] & 3) == 3 ? 30 : 24;                 // where the word about quality lies
    return (sub & 8) && (r.len < at + 2 || b[at] & 0x60) ? 0 : 13;
  }
  // The frame `r` came: whose was the wave that came before it, and what may follow? A function of
  // its own: its stack must not lie below everything else that frame() does.
  __attribute__((noinline)) GUARD_FAST void whose(int kind, int sub, const Rx& r) {
    Crowd& w = here(*crowd);
    const uint8_t* b = r.b;
    const bool receipt = kind == 1 && (sub == 12 || sub == 13);
    const bool names = kind != 1 || (sub >= 8 && sub <= 11 && r.len >= 16);
    const uint32_t air = w.air(r);
    w.learn(r.us, air, stamps);
    uint8_t by[6];                            // its sender, else nothing that anybody looks at
    memcpy(by, b + (names ? 10 : 4), 6);
    by[0] &= 0xFE;                            // see control()
    if (const Crowd::Early* e = w.of(r.us)) {
      w.tally.met++;
      if (receipt) w.tally.receipts++;
      const uint8_t* m = receipt ? sender_of(sub, b + 4, r.us) : names ? by : nullptr;
      // An ACK for an access point from nobody knows whom goes to the Pi under the number of that
      // access point. Not a CTS: with that an access point also reserves the way for itself.
      const bool nameless = receipt && !m && sub == 13;
      if (nameless) m = b + 4;
      const int i = m ? number_of(m) : NOBODY;
      if (i < (nameless ? POINTS : LINES)) {
        w.tally.named += !nameless;
        const uint32_t how = nameless ? NAMELESS : !receipt ? BY_NAME
                             : i < POINTS ? FROM_POINT : FROM_DEVICE;
        const uint32_t sort = static_cast<uint32_t>(r.speed >= OLD_SPEEDS) << 6 |
                              static_cast<uint32_t>(kind << 4 | (kind == 2 ? 0 : sub));
        const uint32_t group = (key(b + 4) ^ sort) * 2654435761u >> 16;
        w.take(*e, i, i < POINTS ? ap[i].v.gen : st[i - POINTS].v.gen,
               receipt ? how : group & ~3u, r);
      }
    }
    w.before.us = r.us;
    w.before.air = air;
    w.before.answer = names ? asks(kind, sub, r) : 0;
    memcpy(w.before.by, by, 6);
    memcpy(w.before.to, b + 4, 6);
  }
  GUARD_FAST void control(int sub, const Rx& r) {
    const uint8_t* b = r.b;
    if (sub == 13) return;                    // ACK: names nobody who sent it
    c.ctrl++;
    c.bytes += r.len + 4u;
    if (sub == 11 && r.len >= 16) c.rts++;
    if (sub == 12) c.cts++;
    if (sub == 12 || (sub == 11 && r.len >= 16)) reserve(le16(b + 2), r.us);
    if (sub == 14) {                          // CF-End: the rest of the time is free again.
      c.nav_us -= still(r.us);                // It carries the access point's address whoever
      nav_end = r.us;                         // sent it, so it counts for nobody
    }
    if (r.len < 16 || sub < 8 || sub > 11) return;
    uint8_t ta[6];
    memcpy(ta, b + 10, 6);
    ta[0] &= 0xFE;                            // this bit of a sender only names a bandwidth
    if (!device(ta)) return;
    followed(ta, r);
    if (find(points, ta) >= 0) point(ta, r);
    else station(ta, sub == 10 || find(points, b + 4) >= 0 ? b + 4 : nullptr, PLAIN, r);
  }
};

// ---- our task: beacons that must have been sent ----
struct Window { uint64_t slot; uint32_t beacons; uint16_t jumps, iv; uint8_t gen, known; };

// How many beacons `p` sent since the last call and how many of them were heard. An access
// point's clock is 0 at a beacon time and one is due every `iv` units of it, so the number of
// the due time follows from the clock in its last beacon. `deaf_ms`: time in which we did not
// listen. False: nothing to compare with yet, then `heard` is what came since it is known.
inline bool wanted(const Point& p, Window& w, uint32_t now_ms, uint32_t ms, uint32_t deaf_ms,
                   uint32_t& heard, uint32_t& want) {
  constexpr uint32_t LATE = 30;               // a beacon may still wait for a free channel
  const uint64_t step = static_cast<uint64_t>(p.iv) * 1024;
  heard = p.beacons;
  want = 0;
  if (!step || !(p.flags & SEEN_BEACON)) return false;
  const uint64_t tsf = le64(p.head + 24);
  const int64_t since = static_cast<int64_t>(static_cast<int32_t>(now_ms - LATE - p.at_ms)) * 1000;
  const uint64_t at = since < 0 && tsf < static_cast<uint64_t>(-since)
                          ? 0 : tsf + static_cast<uint64_t>(since);
  const uint64_t slot = at / step, last = tsf / step;
  const uint32_t total = p.beacons - (last > slot ? 1 : 0);   // the newest: for the next window
  const bool ok = w.known && w.gen == p.gen;
  heard = total;
  if (ok) {
    heard = total - w.beacons;
    if (heard > 0x7fffffff) heard = 0;
    // Its clock jumped (it restarted, or somebody uses its address): count by our own clock.
    const bool steady = w.jumps == p.jumps && w.iv == p.iv && slot >= w.slot;
    const uint64_t due = steady ? slot - w.slot
                                : (static_cast<uint64_t>(ms) * 1000 + step / 2) / step;
    const uint64_t deaf = static_cast<uint64_t>(deaf_ms) * 1000 / step;
    want = due <= deaf ? 0 : due - deaf > 99999 ? 99999 : static_cast<uint32_t>(due - deaf);
  }
  w.slot = slot;
  w.beacons = total;
  w.jumps = p.jumps;
  w.iv = p.iv;
  w.gen = p.gen;
  w.known = 1;
  return ok;
}

// How many different devices had no place since the last call: an estimate from 1,024 bits. The
// first address sets a bit for certain, the next one with 1023/1024 and so on.
inline int left_out(Radio& r) {
  const int old = r.left_turn & 1;
  r.left_turn = static_cast<uint8_t>(!old);
  fence();
  uint32_t zero = 0;
  for (uint32_t& w : r.left[old]) {
    zero += 32u - static_cast<uint32_t>(__builtin_popcount(w));
    w = 0;
  }
  uint32_t sum = 0;                           // in 1/256
  for (uint32_t k = 1024; k > zero; k--) sum += (1024u << 8) / k;
  return static_cast<int>((sum + 128) >> 8);
}

static_assert(sizeof(Station) == 40 && sizeof(Point) == 120 && sizeof(Kept) == 44 &&
              sizeof(Wave) == 116 && sizeof(Sample) == 120,
              "the tables have the size that the design counts with");
static_assert(sizeof(Radio) <= 13312, "13 KB for everything that is heard");

}  // namespace
}  // namespace guard
