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

namespace guard {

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

inline void fence() { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

// The age of something, for our task: what the callback notes while we reckon is newer than
// our `now` and 0 old, not 49 days.
inline uint32_t since(uint32_t now, uint32_t then) {
  const uint32_t age = now - then;
  return age > 0x7fffffff ? 0 : age;
}

typedef uint32_t __attribute__((may_alias)) Word;

template <class T> struct Slot {
  volatile uint32_t ver;
  T v;
  void open() { ver = ver + 1; fence(); }
  void close() { fence(); ver = ver + 1; }
  // For the reader. False: it is being written all the time (cannot happen on one core).
  // The race is wanted, the version settles it: so the race finder of the tests looks away.
  __attribute__((no_sanitize("thread"))) bool copy(T& out) const {
    static_assert(sizeof(T) % 4 == 0 && alignof(T) == 4, "copied word by word");
    for (int i = 0; i < 8; i++) {
      const uint32_t before = ver;
      fence();
      if (before & 1) continue;
      const volatile Word* from = reinterpret_cast<const volatile Word*>(&v);
      Word* to = reinterpret_cast<Word*>(&out);
      for (size_t k = 0; k < sizeof(T) / 4; k++) to[k] = from[k];
      fence();
      if (ver == before) return true;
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
};

struct Station {               // a device that is no access point
  uint32_t last_ms;            // the last frame it sent
  uint32_t to_ms;              // the last frame that an access point sent to it
  uint32_t n;                  // frames it sent
  uint16_t enc, to, probes;    // of them encrypted data; frames sent to it; searches of its own
  uint8_t mac[6], bssid[6];
  int8_t rssi[STRENGTHS];
  uint8_t gen, flags;          // gen: +1 with every new owner of this place
};
enum : uint8_t { BONDED = 1, OWN = 2 };   // it talks to `bssid`; that one is an own one

struct Point {                 // an access point
  uint32_t last_ms, n;         // its last frame, frames it sent
  uint32_t beacons, at_ms;     // beacons heard, arrival of the last one
  uint32_t off_us;             // its clock minus ours, modulo 2^32
  uint32_t kick_ms, kept_ms;   // last disconnect frame in its name; its beacon kept last ...
  uint32_t kept;               // ... and which one that was (value of `beacons`)
  uint16_t jumps, iv, iv_new;  // how often its clock jumped; beacon interval; one on trial
  uint8_t head[HEAD];          // its last beacon as received; its address from byte 10 on
  uint8_t ssid[32];
  int8_t rssi[STRENGTHS];      // of its last beacons: slow frames, always sent the same way
  uint8_t ssid_len, ch, gen, flags;
  int8_t last_rssi;
  uint8_t iv_votes;
};
enum : uint8_t { SEEN_BEACON = 1, OPEN = 2, WATCH = 4, TOLD = 8 };
// WATCH: its next beacons are kept. TOLD: it has said whether it encrypts.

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

inline uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | p[1] << 8); }
inline uint32_t le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0] | p[1] << 8 | p[2] << 16) | static_cast<uint32_t>(p[3]) << 24;
}
inline uint64_t le64(const uint8_t* p) {
  return le32(p) | static_cast<uint64_t>(le32(p + 4)) << 32;
}
inline bool same(const uint8_t* a, const uint8_t* b) {
  return le32(a + 2) == le32(b + 2) && le16(a) == le16(b);
}
inline bool device(const uint8_t* m) {        // an address of one device: no group, not zero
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
constexpr uint32_t widened(uint32_t old) {
  return old | (lacking(old) & 1 ? F_MGMT : 0) | (lacking(old) & 2 ? F_CTRL : 0) |
         (lacking(old) & 4 ? F_DATA : 0);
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

class Radio {
 public:
  // --- written by the Wi-Fi task only ---
  uint32_t skey[STATION_PLACES], pkey[POINT_PLACES];   // 0: empty place
  uint32_t salt;                              // random, odd: nobody can invent equal keys
  Slot<Station> st[STATION_PLACES];
  Slot<Point> ap[POINT_PLACES];
  Slot<Kept> kick[KEPT], beacon[KEPT];        // disconnect frames; beacons beside them
  uint32_t kicks, beacons;                    // kept so far
  volatile uint32_t bursts;                   // grows with every kept frame of a burst
  Slot<Wave> wave[WAVES];
  volatile uint32_t waves;
  Counts c;
  volatile uint32_t at_ms;                    // when the last frame came, and on which channel
  volatile uint8_t ch;
  uint32_t wave_ms;
  uint32_t budget_ms;
  uint8_t budget;                             // the brake
  // --- set by our task while the callback stands aside ---
  Follow follow;
  uint8_t wave_on, wave_from[6];
  uint8_t owns, own[OWNS][6];                 // the own access points, named by the Pi
  // --- set by our task at any time ---
  volatile uint8_t frozen;                    // the rings are being sent: they stay as they are
  volatile uint8_t left_turn;                 // our task turns it, then counts the other half
  volatile uint32_t nav_turn;                 // nav_max begins anew
  uint32_t left[2][32];                       // who had no place: one bit for each address

  void clear(uint32_t random) {
    memset(static_cast<void*>(this), 0, sizeof(*this));
    salt = random | 1;
  }
  uint32_t key(const uint8_t* m) const {
    const uint32_t k = le32(m + 2) + le16(m) * salt;
    return k ? k : 1;
  }

  // One received frame. kind: 0 management, 1 control, 2 data (as the driver says).
  void frame(int kind, const Rx& r) {
    c.seen++;
    at_ms = r.ms;
    ch = r.ch;
    if (!(c.seen & 15)) forget_one(r.ms);
    if (budget_ms != r.ms) { budget_ms = r.ms; budget = PER_MS; }
    if (!budget) { c.shed++; return; }
    budget--;
    const uint8_t* b = r.b;
    if (r.len < 10 || (b[0] & 3)) { c.bad++; return; }
    const int type = b[0] >> 2 & 3, sub = b[0] >> 4;
    if (type != kind || type == 3) { c.bad++; return; }
    if (type == 1) { control(sub, r); return; }
    if (r.len < 24 || !device(b + 10)) { c.bad++; return; }
    c.bytes += r.len + 4u;
    if (b[1] & 0x08) c.retry++;
    if (follow.on && same(b + 10, follow.mac)) followed(r);
    if (type == 0) { c.mgmt++; management(sub, r); } else { c.data++; data(sub, r); }
  }

  // One wave sample. h: the frame, sig: its length with check sum; iq: 64 pairs in the order
  // 0..31, -32..-1. An acknowledgement names only its receiver: it was sent by the access point
  // which that device talks to. Those come also from routers whose data cannot be read here.
  void waves_in(const uint8_t* h, int sig, uint8_t mode, int8_t rssi, uint32_t ms,
                const int8_t* iq, int bytes, bool first_word_invalid) {
    if (!wave_on || bytes < 128 || sig < 14 || ms - wave_ms < 20) return;
    const int type = h[0] >> 2 & 3, sub = h[0] >> 4;
    if (type == 1 && (sub == 12 || sub == 13)) {
      const int i = find_st(h + 4);
      if (i < 0 || !(st[i].v.flags & BONDED) || !same(st[i].v.bssid, wave_from)) return;
    } else {
      if (sig < 20) return;
      uint8_t ta[6];
      memcpy(ta, h + 10, 6);
      ta[0] &= 0xFE;
      if (!same(ta, wave_from)) return;
    }
    wave_ms = ms;
    Slot<Wave>& s = wave[waves % WAVES];
    s.open();
    s.v.ms = ms;
    s.v.rssi = rssi;
    s.v.group = (le32(h + 6) + le16(h + 4)) * 2654435761u ^
                static_cast<uint32_t>(mode << 6 | type << 4 | (type == 2 ? 0 : sub));
    memcpy(s.v.iq, iq + 2 * 38, CARRIERS);                    // -26..-1
    memcpy(s.v.iq + CARRIERS, iq + 2, CARRIERS);              // 1..26
    if (first_word_invalid) memcpy(s.v.iq + CARRIERS, iq + 4, 2);   // 0 and 1 are spoilt then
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
  bool mine(const uint8_t* b) const {
    for (int i = 0; i < owns; i++) if (same(own[i], b)) return true;
    return false;
  }
  // The place of an access point, -1 for none. Without the writer's short cut.
  int point_of(const uint8_t* mac) const {
    const uint32_t k = key(mac);
    for (int i = 0; i < POINT_PLACES; i++) if (pkey[i] == k) return i;
    return -1;
  }
  // The last sign of a device: its own frames, or the ones sent to it.
  static uint32_t age(const Station& s, uint32_t now) {
    const uint32_t a = now - s.last_ms, b = now - s.to_ms;
    return s.n == 0 ? b : s.to && b < a ? b : a;
  }

 private:
  uint8_t last_st, last_ap, turn;             // frames come in rows from one sender
  uint32_t nav_end, nav_seen;
  // The rings in small: keys of sender and receiver, a number for each pair of them, how many
  // frames a pair has, and for each beacon how many disconnect frames its sender has.
  uint32_t kick_from[KEPT], kick_to[KEPT], beacon_from[KEPT];
  uint8_t kick_pair[KEPT], pair_has[KEPT], beacon_named[KEPT];
  uint32_t lately[BURST - 1];

  int find_st(const uint8_t* m) {
    const uint32_t k = key(m);
    if (skey[last_st] == k && same(st[last_st].v.mac, m)) return last_st;
    for (int i = 0; i < STATION_PLACES; i++)
      if (skey[i] == k && same(st[i].v.mac, m)) return last_st = static_cast<uint8_t>(i);
    return -1;
  }
  int find_ap(const uint8_t* m) {
    const uint32_t k = key(m);
    if (pkey[last_ap] == k && same(ap[last_ap].v.head + 10, m)) return last_ap;
    for (int i = 0; i < POINT_PLACES; i++)
      if (pkey[i] == k && same(ap[i].v.head + 10, m)) return last_ap = static_cast<uint8_t>(i);
    return -1;
  }

  // The place among the settled that may be given away, -1 for none. Devices of the own network
  // stay as long as they are remembered at all; for a new one of them the oldest stranger goes.
  int settle_st(uint32_t now, bool for_own) const {
    int best = -1;
    uint32_t worst = 0;
    for (int i = 0; i < STATIONS; i++) {
      if (!skey[i]) return i;
      const Station& s = st[i].v;
      const uint32_t a = age(s, now);
      if (a > FORGET_MS) return i;
      if (s.flags & OWN) continue;
      const uint32_t limit = for_own ? 0 : s.flags & BONDED ? 120000 : 30000;
      if (a >= limit && a - limit >= worst) { worst = a - limit; best = i; }
    }
    return best;
  }
  // One place after the other is emptied when its time is over, so that no age ever becomes
  // longer than the clock can tell.
  void forget_one(uint32_t now) {
    turn = static_cast<uint8_t>((turn + 1) % (STATION_PLACES + POINT_PLACES + 2 * KEPT));
    int i = turn;
    if (i < STATION_PLACES) {
      if (skey[i] && age(st[i].v, now) > FORGET_MS) skey[i] = 0;
      return;
    }
    i -= STATION_PLACES;
    if (i < POINT_PLACES) {
      if (pkey[i] && now - ap[i].v.last_ms > FORGET_MS) pkey[i] = 0;
      return;
    }
    i -= POINT_PLACES;
    if (frozen) return;
    if (i < KEPT) {
      if (kick[i].v.len && now - kick[i].v.ms > 0x7fffffff) drop_kick(i);
    } else if (beacon[i - KEPT].v.len && now - beacon[i - KEPT].v.ms > 0x7fffffff) {
      empty(beacon[i - KEPT]);
    }
  }
  void no_place(const uint8_t* m) {
    const uint32_t h = (le32(m + 2) ^ le16(m)) * 2654435761u >> 22;
    left[left_turn & 1][h >> 5] |= 1u << (h & 31);
    c.evicted++;
  }

  // ---- devices ----
  int new_st(const uint8_t* m, uint32_t now) {
    int at = STATIONS;
    uint32_t oldest = 0;
    for (int i = STATIONS; i < STATION_PLACES; i++) {
      if (!skey[i]) { at = i; oldest = 0; break; }
      const uint32_t a = age(st[i].v, now);
      if (a >= oldest) { oldest = a; at = i; }
    }
    if (skey[at] && oldest < FORGET_MS) no_place(st[at].v.mac);
    Slot<Station>& s = st[at];
    s.open();
    const uint8_t gen = s.v.gen;
    memset(&s.v, 0, sizeof(s.v));
    memcpy(s.v.mac, m, 6);
    s.v.gen = static_cast<uint8_t>(gen + 1);
    s.close();
    skey[at] = key(m);
    return at;
  }
  // A newcomer with its third sign settles, if there is room; else it asks again with every
  // sixteenth, because looking through all places is the longest work of the callback.
  void grow_st(int i, uint32_t now) {
    if (i < STATIONS) return;
    const uint32_t n = st[i].v.n + st[i].v.to;
    if (n < 3 || (n > 3 && (n & 15))) return;
    const int to = settle_st(now, st[i].v.flags & OWN);
    if (to < 0) return;
    if (skey[to] && age(st[to].v, now) < FORGET_MS) no_place(st[to].v.mac);
    move(st[i], st[to]);
    skey[to] = skey[i];
    skey[i] = 0;
    last_st = static_cast<uint8_t>(to);
  }
  template <class T> static void move(Slot<T>& from, Slot<T>& to) {
    to.open();
    uint8_t gen = to.v.gen;
    to.v = from.v;
    to.v.gen = static_cast<uint8_t>(gen + 1);
    to.close();
    from.open();
    gen = from.v.gen;
    memset(static_cast<void*>(&from.v), 0, sizeof(from.v));
    from.v.gen = static_cast<uint8_t>(gen + 1);
    from.close();
  }
  void join(Station& s, const uint8_t* bssid) {
    if ((s.flags & BONDED) && same(s.bssid, bssid)) return;
    memcpy(s.bssid, bssid, 6);
    s.flags = mine(bssid) ? BONDED | OWN : BONDED;
  }
  enum : uint8_t { PLAIN, ENCRYPTED, PROBE };
  void sent_by_station(const uint8_t* m, const uint8_t* bssid, uint8_t what, const Rx& r) {
    int i = find_st(m);
    if (i < 0) i = new_st(m, r.ms);
    Slot<Station>& s = st[i];
    s.open();
    s.v.last_ms = r.ms;
    s.v.rssi[s.v.n % STRENGTHS] = r.rssi;
    s.v.n++;
    if (what == ENCRYPTED) s.v.enc++;
    if (what == PROBE) s.v.probes++;
    if (bssid) join(s.v, bssid);
    s.close();
    grow_st(i, r.ms);
  }
  void sent_to_station(const uint8_t* m, const uint8_t* bssid, uint32_t now) {
    int i = find_st(m);
    if (i < 0) i = new_st(m, now);
    Slot<Station>& s = st[i];
    s.open();
    s.v.to_ms = now;
    s.v.to++;
    join(s.v, bssid);
    s.close();
    grow_st(i, now);
  }

  // ---- access points ----
  int new_ap(const uint8_t* m, uint32_t now) {
    int at = POINTS;
    uint32_t oldest = 0;
    for (int i = POINTS; i < POINT_PLACES; i++) {
      if (!pkey[i]) { at = i; oldest = 0; break; }
      const uint32_t a = now - ap[i].v.last_ms;
      if (a >= oldest) { oldest = a; at = i; }
    }
    if (pkey[at] && oldest < FORGET_MS) c.evicted++;
    Slot<Point>& p = ap[at];
    p.open();
    const uint8_t gen = p.v.gen;
    memset(&p.v, 0, sizeof(p.v));
    memcpy(p.v.head + 10, m, 6);
    p.v.gen = static_cast<uint8_t>(gen + 1);
    p.close();
    pkey[at] = key(m);
    return at;
  }
  // An access point settles at once when a place is free. Nobody may be asked to be heard ten
  // times among the newcomers first: access points speak in turn, so nine of them would push
  // each other out of eight places for ever. Instead one that was heard less than ten times
  // loses its place after 5 silent seconds, the others after a minute.
  int grow_ap(int i, uint32_t now) {
    if (i < POINTS) return i;
    const bool me = mine(ap[i].v.head + 10);
    int to = -1;
    uint32_t worst = 0;
    for (int k = 0; k < POINTS; k++) {
      if (!pkey[k]) { to = k; break; }
      const Point& p = ap[k].v;
      const uint32_t a = now - p.last_ms, limit = me ? 0 : p.n < 10 ? 5000 : 60000;
      if (a >= limit && a - limit >= worst && !mine(p.head + 10)) { worst = a - limit; to = k; }
    }
    if (to < 0) return i;
    if (pkey[to] && now - ap[to].v.last_ms < FORGET_MS) c.evicted++;
    move(ap[i], ap[to]);
    pkey[to] = pkey[i];
    pkey[i] = 0;
    return last_ap = static_cast<uint8_t>(to);
  }
  int sent_by_point(const uint8_t* m, const Rx& r) {
    int i = find_ap(m);
    if (i < 0) i = new_ap(m, r.ms);
    Slot<Point>& p = ap[i];
    p.open();
    p.v.last_ms = r.ms;
    p.v.last_rssi = r.rssi;
    p.v.n++;
    p.close();
    return grow_ap(i, r.ms);
  }
  void followed(const Rx& r) {
    follow.v[follow.n % sizeof(follow.v)] = r.rssi;
    fence();
    follow.n = follow.n + 1;
  }

  // ---- the proof rings ----
  void put(Slot<Kept>& k, uint32_t nr, uint32_t ms, int8_t rssi, const uint8_t* b, int len) {
    k.open();
    k.v.ms = ms;
    k.v.nr = static_cast<uint16_t>(nr);
    k.v.rssi = rssi;
    k.v.len = static_cast<uint8_t>(len);
    memcpy(k.v.b, b, static_cast<size_t>(len));
    k.close();
  }
  static void empty(Slot<Kept>& k) { k.open(); k.v.len = 0; k.close(); }
  void drop_kick(int i) {
    pair_has[kick_pair[i]]--;
    for (int k = 0; k < KEPT; k++)
      if (beacon_from[k] == kick_from[i] && beacon_named[k]) beacon_named[k]--;
    empty(kick[i]);
  }
  // The access points here send so many disconnect frames that "the last 32" would cover less
  // than a second, and a forger who stopped a second ago would be gone. So the oldest frame of
  // the pair (sender, receiver) that has the most of them makes room.
  void keep_kick(const Rx& r) {
    const uint8_t* b = r.b;
    const uint32_t from = key(b + 10), to = key(b + 4);
    int pair = -1, at = -1, oldest = 0;
    uint16_t far = 0;
    for (int i = 0; i < KEPT; i++) {
      const Kept& k = kick[i].v;
      if (!k.len) { if (at < 0) at = i; continue; }
      if (kick_from[i] == from && kick_to[i] == to) {
        pair = kick_pair[i];
        // The radio repeats an unanswered frame, with the same number: that is no new one.
        if ((b[1] & 0x08) && le16(k.b + 22) == le16(b + 22)) return;
      }
      const uint16_t a = static_cast<uint16_t>(kicks - k.nr);
      if (a >= far) { far = a; oldest = i; }
    }
    if (at < 0 && r.ms - kick[oldest].v.ms > STALE_KICK_MS) at = oldest;
    if (at < 0) {
      int most = 0;
      far = 0;
      for (int i = 0; i < KEPT; i++) {
        const int has = pair_has[kick_pair[i]] + (kick_pair[i] == pair);
        const uint16_t a = static_cast<uint16_t>(kicks - kick[i].v.nr);
        if (has > most || (has == most && a > far)) { most = has; far = a; at = i; }
      }
    }
    const uint32_t gone = kick[at].v.len ? kick_from[at] : 0; // no key is 0
    if (gone) pair_has[kick_pair[at]]--;
    if (pair < 0) for (pair = 0; pair_has[pair];) pair++;     // 31 frames: one of 32 is free
    pair_has[pair]++;
    kick_pair[at] = static_cast<uint8_t>(pair);
    kick_from[at] = from;
    kick_to[at] = to;
    for (int k = 0; k < KEPT && gone != from; k++) {
      if (beacon_from[k] == from) beacon_named[k]++;
      else if (gone && beacon_from[k] == gone) beacon_named[k]--;
    }
    put(kick[at], kicks, r.ms, r.rssi, b, r.len < KICK_HEAD ? r.len : KICK_HEAD);
    uint32_t& before = lately[kicks % (BURST - 1)];
    if (kicks >= BURST - 1 && r.ms - before <= BURST_MS) bursts = bursts + 1;
    before = r.ms;
    kicks++;
  }
  // The oldest beacon of somebody without a disconnect frame makes room, else the oldest.
  void keep_beacon(uint32_t ms, int8_t rssi, const uint8_t* b) {
    const uint32_t from = key(b + 10);
    int at = -1, oldest = 0, spare = -1, named = 0;
    uint16_t far = 0, spare_far = 0;
    for (int i = 0; i < KEPT; i++) {
      if (kick[i].v.len && kick_from[i] == from) named++;
      const Kept& k = beacon[i].v;
      if (!k.len) { if (at < 0) at = i; continue; }
      const uint16_t a = static_cast<uint16_t>(beacons - k.nr);
      if (a >= far) { far = a; oldest = i; }
      if (!beacon_named[i] && a >= spare_far) { spare_far = a; spare = i; }
    }
    if (at < 0 && spare < 0 && !named) return;                // it is the spare one itself
    if (at < 0) at = spare < 0 ? oldest : spare;
    put(beacon[at], beacons, ms, rssi, b, HEAD);
    beacon_from[at] = from;
    beacon_named[at] = static_cast<uint8_t>(named);
    beacons++;
  }
  void disconnect(const Rx& r) {
    if (frozen) return;
    keep_kick(r);
    const int i = find_ap(r.b + 10);
    if (i < 0) return;
    Slot<Point>& p = ap[i];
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
  void beacon_in(int i, bool is_beacon, const Rx& r) {
    const uint8_t* b = r.b;
    Slot<Point>& p = ap[i];
    p.open();
    if (is_beacon) {
      const uint32_t off = le32(b + 24) - r.ms * 1000u;
      const int32_t moved = static_cast<int32_t>(off - p.v.off_us);
      if ((p.v.flags & SEEN_BEACON) &&
          (moved > static_cast<int32_t>(JUMP_US) || moved < -static_cast<int32_t>(JUMP_US)))
        p.v.jumps++;
      p.v.off_us = off;
      p.v.rssi[p.v.beacons % STRENGTHS] = r.rssi;
      p.v.beacons++;
      p.v.at_ms = r.ms;
      memcpy(p.v.head, b, HEAD);
      interval(p.v, le16(b + 32));
      p.v.flags |= SEEN_BEACON;
    }
    p.v.flags = static_cast<uint8_t>((p.v.flags & ~OPEN) | TOLD | (b[34] & 0x10 ? 0 : OPEN));
    if (!p.v.ch) p.v.ch = r.ch;
    fields(p.v, b, r.len);
    if (p.v.flags & WATCH && r.ms - p.v.kick_ms >= WATCH_MS)
      p.v.flags &= static_cast<uint8_t>(~WATCH);
    const bool keep = is_beacon && !frozen && p.v.flags & WATCH &&
                      (!p.v.kept || r.ms - p.v.kept_ms >= WATCH_STEP_MS);
    if (keep) { p.v.kept_ms = r.ms; p.v.kept = p.v.beacons; }
    p.close();
    if (keep) keep_beacon(r.ms, r.rssi, b);
  }
  // Another interval counts after three beacons in a row: one forged one must not change it.
  static void interval(Point& p, uint16_t iv) {
    if (iv == p.iv || iv < 20 || iv > 1000) { p.iv_votes = 0; return; }
    if (iv != p.iv_new) { p.iv_new = iv; p.iv_votes = 0; }
    if (!p.iv || ++p.iv_votes >= 3) { p.iv = iv; p.iv_votes = 0; }
  }
  // Its name and its channel are among the first fields.
  static void fields(Point& p, const uint8_t* b, int len) {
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
  void management(int sub, const Rx& r) {
    const uint8_t* b = r.b;
    if (sub == 8 || sub == 5) {
      if (sub == 8) c.beacon++;
      if (r.len < HEAD) c.bad++; else beacon_in(sent_by_point(b + 10, r), sub == 8, r);
      return;
    }
    switch (sub) {
      case 10: c.disassoc++; break;
      case 12: c.deauth++; break;
      case 11: c.auth++; break;
      case 0: case 1: case 2: case 3: c.assoc++; break;
    }
    if (sub == 1 || sub == 3 || same(b + 10, b + 16) || find_ap(b + 10) >= 0) {
      sent_by_point(b + 10, r);
    } else {
      // Who wants to join, or talks to an access point that is known: that is its own one.
      const bool joins = (sub == 0 || sub == 2 || sub == 11 || sub == 13) && find_ap(b + 16) >= 0;
      sent_by_station(b + 10, joins ? b + 16 : nullptr, sub == 4 ? PROBE : PLAIN, r);
    }
    if (sub == 10 || sub == 12) disconnect(r);                // now its sender has a place
  }
  void data(int sub, const Rx& r) {
    const uint8_t* b = r.b;
    const uint8_t what = !(sub & 4) && (b[1] & 0x40) ? ENCRYPTED : PLAIN;   // 4: no contents
    switch (b[1] & 3) {
      case 1:                                                 // to an access point
        sent_by_station(b + 10, device(b + 4) ? b + 4 : nullptr, what, r);
        return;
      case 2:                                                 // from an access point
        sent_by_point(b + 10, r);
        if (device(b + 4)) sent_to_station(b + 4, b + 10, r.ms);
        return;
      default:
        if (find_ap(b + 10) >= 0) sent_by_point(b + 10, r);
        else sent_by_station(b + 10, nullptr, what, r);
    }
  }
  uint32_t still(uint32_t us) const {         // what is left of the reserved time
    const uint32_t rest = nav_end - us;
    return rest <= 0x7fff ? rest : 0;         // more cannot be: it is long over
  }
  void reserve(uint16_t dur, uint32_t us) {   // the union of the reserved times
    if (dur & 0x8000) return;                 // that is no time
    if (nav_seen != nav_turn) { nav_seen = nav_turn; c.nav_max = 0; }
    if (dur > c.nav_max) c.nav_max = dur;
    const uint32_t rest = still(us);
    if (dur <= rest) return;
    c.nav_us += dur - rest;
    nav_end = us + dur;
  }
  void control(int sub, const Rx& r) {
    const uint8_t* b = r.b;
    if (sub == 13) return;                    // ACK: names nobody who sent it
    c.ctrl++;
    c.bytes += r.len + 4u;
    if (sub == 12) { c.cts++; reserve(le16(b + 2), r.us); return; }
    if (sub == 14) {                          // CF-End: the rest of the time is free again.
      c.nav_us -= still(r.us);                // It carries the access point's address whoever
      nav_end = r.us;                         // sent it, so it counts for nobody
      return;
    }
    if (r.len < 16 || sub < 8 || sub > 11) return;
    if (sub == 11) { c.rts++; reserve(le16(b + 2), r.us); }
    uint8_t ta[6];
    memcpy(ta, b + 10, 6);
    ta[0] &= 0xFE;                            // this bit of a sender only names a bandwidth
    if (!device(ta)) return;
    if (follow.on && same(ta, follow.mac)) followed(r);
    if (find_ap(ta) >= 0) sent_by_point(ta, r);
    else sent_by_station(ta, sub == 10 || find_ap(b + 4) >= 0 ? b + 4 : nullptr, PLAIN, r);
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
              sizeof(Wave) == 116, "the tables have the size that the design counts with");
static_assert(sizeof(Radio) <= 13312, "13 KB for everything that is heard");

}  // namespace guard
