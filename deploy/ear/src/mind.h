// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// What an extra ear does: how it talks with the box, which waves go out and which stay, and how it
// gets a new program. How a talk goes stands in README.md; the language is in talk.h.
//
// Pure logic: no chip, no socket, no clock. Whatever it needs from the board it asks of Body, and
// the time comes in with each call. So the Pi's tests play both sides of it, days in a minute.
#pragma once
#include "book.h"
#include "listen.h"

namespace ear {
namespace {                                   // for one file only, as in guard_radio.h

#ifndef EAR_PROGRAM                           // the version of this program: a new one has one more
#define EAR_PROGRAM 1
#endif
constexpr uint16_t PROGRAM = EAR_PROGRAM;

constexpr uint32_t STATE_MS = 5000;           // how it is
constexpr uint32_t LEASE_MS = 30000;          // so long a RATE counts
constexpr uint32_t SILENT_BOX_MS = 60000;     // then the talk is over, and the ear says hello again
constexpr uint32_t EVERYBODY_MS = 30000;      // then it asks the whole network for the box
constexpr uint32_t WIFI_ANEW_MS = 600000;     // without the box; the third time all begins anew
constexpr uint32_t AIM_MS = 500;              // where are they of whom the box wants more?
#ifndef EAR_TRIAL_MS                          // shorter only in a test
#define EAR_TRIAL_MS 300000
#endif
constexpr uint32_t TRIAL_MS = EAR_TRIAL_MS;   // a new program has to find the box in this time

struct Address {
  uint8_t ip[4];
  uint16_t port;
  bool operator==(const Address& o) const { return !memcmp(ip, o.ip, 4) && port == o.port; }
};

class Body {                                  // the board
 public:
  virtual uint32_t chance() = 0;
  virtual bool online() = 0;                  // it has an address in the network
  virtual Address everybody() = 0;            // of its network
  virtual bool send(const uint8_t* packet, int n, const Address& to) = 0;    // false: no room now
  virtual void look(State& s) = 0;            // fills in what only the board knows
  virtual void measure(bool yes) = 0;         // begin or end to measure waves
  virtual void welcomed(const Address& box) = 0;
  virtual void listed() = 0;                  // there is another list
  virtual void wifi_anew() = 0;
  virtual void restart(Reason why) = 0;
  virtual void forget() = 0;                  // wipes the settings. Nothing is said after it
  // The other place for a program. `at` counts from its beginning.
  virtual uint32_t room() = 0;
  virtual bool wipe(uint32_t at, uint32_t n) = 0;             // whole blocks of 4096
  virtual bool write(uint32_t at, const uint8_t* from, uint32_t n) = 0;
  virtual bool read(uint32_t at, uint8_t* to, uint32_t n) = 0;
  virtual bool start_other() = 0;             // begins anew with it, on trial; false: it is no good
  virtual void keep_this() = 0;               // the program on trial has shown that it works
  virtual void go_back() = 0;                 // ... or not
};

// ------------------------------------------------------------------ which waves go out
// At most so many a second as the box said. When there are more, a line that talks much must not
// push out one that talks little: whoever has waited longest is next, and when no place is left the
// line with the most waiting gives up its oldest. The receipts from nobody knows whom may take half
// of what is allowed, and take turns with the others.
class Pool {
 public:
  static constexpr int ROOM = 48, FULL = 10;  // a packet goes when ten waves wait, ...
  static constexpr uint32_t WAIT_MS = 100;    // ... or so long after the first of them
  static constexpr uint32_t LATE_MS = 500;    // older ones are worth nothing any more
  static_assert(FULL <= WAVES_MAX, "they fit into one packet");

  uint32_t lost = 0;                          // waves with a name that had to stay

  void begin(uint32_t now) {
    for (Heard& h : waits) h.wave.how = FREE;
    memset(many, 0, sizeof(many));
    for (uint32_t& ms : last_ms) ms = now - 1000;
    budget = some = 0;
    filled_ms = sent_ms = now;
  }
  void keep(const Heard& h, const Rate& rate, uint32_t now) {
    if (!nameless(h) && !h.beam && rate.step > guard::STEP_MS) {      // less often than measured
      uint32_t& last = last_ms[2 * h.line + (h.wave.how != NAMED)];
      if (h.ms - last < rate.step) return;
      last = h.ms;
    }
    int at = -1, most = 0;
    for (int i = 0; i < ROOM && most < EMPTY; i++) {
      const bool there = worth(waits[i], now);
      const bool more = there && (nameless(waits[i]) || waits[i].beam);
      const int weight = !there ? EMPTY : many[queue(waits[i])] * (more ? 1 : 4);
      if (weight > most || (weight == most && earlier(waits[i].ms, waits[at].ms))) {
        most = weight;
        at = i;
      }
    }
    if (at < 0) return;
    drop(waits[at], true);
    waits[at] = h;
    many[queue(h)]++;
  }
  // How many go out now; `out` gets them in the order in which they were heard.
  int take(Wave* out, const Rate& rate, uint32_t now) {
    fill(rate, now);
    int ready = 0, few = static_cast<int>(some / WAVE);
    bool old = false;
    for (Heard& h : waits) {
      if (!worth(h, now) || (nameless(h) && --few < 0)) continue;
      ready++;
      old = old || since(now, h.ms) >= WAIT_MS;
    }
    const int may = static_cast<int>(budget / WAVE);
    if (ready > may) ready = may;
    if (ready < FULL && !(ready && old && since(now, sent_ms) >= WAIT_MS)) return 0;
    if (ready > FULL) ready = FULL;
    int n = 0;
    for (int i; n < ready && (i = next()) >= 0; n++) {
      Heard& h = waits[i];
      turn[bucket(h)] = ++turns;
      was_nameless = nameless(h);
      if (was_nameless) some -= WAVE; else named_turn++;
      budget -= WAVE;
      int at = n;
      for (; at && earlier(h.wave.at, out[at - 1].at); at--) out[at] = out[at - 1];
      out[at] = h.wave;
      drop(h, false);
    }
    if (n) sent_ms = now;
    return n;
  }

 private:
  static constexpr uint8_t FREE = 255;
  static constexpr int EMPTY = 1024, OTHERS = 4;
  static constexpr uint32_t WAVE = 1000;      // the budgets count thousandths of a wave
  static constexpr uint32_t SPARE_MS = 150;   // what was not used so long ago is gone

  static bool nameless(const Heard& h) { return h.wave.how == OF_NOBODY; }
  static int queue(const Heard& h) { return nameless(h) ? guard::LINES : h.line; }
  static int bucket(const Heard& h) { return h.line + (nameless(h) ? guard::LINES : 0); }
  static bool earlier(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }
  void fill(const Rate& rate, uint32_t now) {
    uint32_t ms = since(now, filled_ms);
    if (ms > SPARE_MS) ms = SPARE_MS;
    filled_ms = now;
    const uint32_t most = std::max(WAVE, rate.most * SPARE_MS);
    budget = std::min(budget + rate.most * ms, most);
    some = std::min(some + rate.most * ms / 2, std::max(WAVE, most / 2));
    if (!rate.most) budget = some = 0;
  }
  void drop(Heard& h, bool left_out) {
    if (h.wave.how == FREE) return;
    if (left_out && !nameless(h)) lost++;
    many[queue(h)]--;
    h.wave.how = FREE;
  }
  bool worth(Heard& h, uint32_t now) {
    if (h.wave.how == FREE) return false;
    if (since(now, h.ms) <= LATE_MS) return true;
    drop(h, true);
    return false;
  }
  // One with a name and one without in turn, as long as there are both. Of those with a name first
  // the ones of which the box wants more, but each fourth is of somebody else. Among these the line
  // that has waited longest, and of that line its oldest.
  int next() const {
    int best = -1, first = 0;
    for (int i = 0; i < ROOM; i++) {
      const Heard& h = waits[i];
      if (h.wave.how == FREE || (nameless(h) && some < WAVE)) continue;
      const int rank = (nameless(h) != was_nameless ? 2 : 0) +
                       (!nameless(h) && h.beam == (named_turn % OTHERS != 0) ? 1 : 0);
      if (best >= 0) {
        const Heard& b = waits[best];
        if (rank != first ? rank < first
            : bucket(b) != bucket(h) ? !earlier(turn[bucket(h)], turn[bucket(b)])
            : !earlier(h.wave.at, b.wave.at)) continue;
      }
      best = i;
      first = rank;
    }
    return best;
  }

  Heard waits[ROOM];
  uint8_t many[guard::LINES + 1];             // waiting of each line, and of all without a name
  uint32_t turn[2 * guard::LINES] = {}, turns = 0, named_turn = 0;
  uint32_t last_ms[2 * guard::LINES];
  uint32_t budget = 0, some = 0;              // for all of them, and for those without a name
  uint32_t filled_ms = 0, sent_ms = 0;
  bool was_nameless = false;
};

// ------------------------------------------------------------------ a new program
// It comes in pieces, eight at a time, into the place that is not in use. Nothing is started before
// all of it was read back from the flash and has the right sum. If the power goes meanwhile, the
// program that runs now simply runs again.
class Fetch {
 public:
  // A piece that does not come is asked for again. On a slow way the answer may only be late: then
  // to ask more often would only make it slower, so the patience grows with each vain question.
  static constexpr uint32_t AGAIN_MS = 300, AGAIN_MOST_MS = 5000, GIVE_UP_MS = 60000;
  bool busy() const { return what.size != 0; }
  const Update& wanted() const { return what; }

  void begin(const Update& u, uint32_t room, uint32_t now) {
    if (busy() && !memcmp(u.sha256, what.sha256, 32) && u.size == what.size) return;
    what = {};
    if (!u.size || u.size > room || !u.piece || u.piece > PIECE_BYTES || u.program == PROGRAM ||
        (u.size - 1) / u.piece > 0xffff) return;
    what = u;
    done = wiped = checked = 0;
    here = 0;
    again_ms = AGAIN_MS;
    sum.begin();
    asked = false;
    moved_ms = now;
  }
  void stop() { what = {}; }
  // Returns false when the flash does not take it.
  bool piece(const Piece& p, Body& body, uint32_t now) {
    if (!busy() || p.program != what.program || done >= what.size) return true;
    const uint32_t first = done / what.piece, k = p.index - first;
    if (p.index < first || k >= pieces() || p.bytes != length(k) || here >> k & 1) return true;
    memcpy(room_ + k * what.piece, p.data, static_cast<size_t>(p.bytes));
    here |= 1u << k;
    moved_ms = asked_ms = now;
    if (here != (1u << pieces()) - 1) return true;
    const uint32_t n = std::min<uint32_t>(GIVE_MAX * what.piece, what.size - done);
    while (wiped < done + n) {
      if (!body.wipe(wiped, SETTINGS_SECTOR)) return false;
      wiped += SETTINGS_SECTOR;
    }
    if (!body.write(done, room_, n)) return false;
    done += n;
    here = 0;
    asked = false;
    again_ms = std::max(AGAIN_MS, again_ms / 2);
    return true;
  }
  // What to ask for now: how many GIVE lie in `out`.
  int ask(Give out[GIVE_MAX], uint32_t now) {
    if (!busy() || done >= what.size || (asked && since(now, asked_ms) < again_ms)) return 0;
    if (since(now, moved_ms) >= GIVE_UP_MS) { stop(); return 0; }
    if (asked) again_ms = std::min(AGAIN_MOST_MS, 2 * again_ms);
    asked = true;
    asked_ms = now;
    int n = 0;
    for (uint32_t k = 0; k < pieces(); k++) {
      if (here >> k & 1) continue;
      if (n && out[n - 1].first + out[n - 1].many == done / what.piece + k) out[n - 1].many++;
      else out[n++] = {what.program, static_cast<uint16_t>(done / what.piece + k), 1};
    }
    return n;
  }
  // When all of it is there: a part of the proof with each call. 1: it is right, -1: it is not.
  int check(Body& body) {
    if (!busy() || done < what.size) return 0;
    for (int k = 0; k < 4 && checked < what.size; k++) {
      const uint32_t n = std::min<uint32_t>(sizeof(room_), what.size - checked);
      if (!body.read(checked, room_, n)) return -1;
      sum.add(room_, n);
      checked += n;
    }
    if (checked < what.size) return 0;
    uint8_t is[32];
    sum.end(is);
    return memcmp(is, what.sha256, 32) ? -1 : 1;
  }

 private:
  uint32_t pieces() const {                   // that belong together now: eight, at the end fewer
    return std::min<uint32_t>(GIVE_MAX, (what.size - done + what.piece - 1) / what.piece);
  }
  int length(uint32_t k) const {
    return static_cast<int>(std::min<uint32_t>(what.piece, what.size - done - k * what.piece));
  }
  Update what = {};                           // size 0: nothing to do
  uint32_t done = 0, wiped = 0, checked = 0;  // bytes in the flash, wiped there, read back
  uint32_t here = 0;                          // which of the eight are here
  uint32_t asked_ms = 0, moved_ms = 0, again_ms = AGAIN_MS;
  bool asked = false;
  Sha256 sum;
  uint8_t room_[GIVE_MAX * PIECE_BYTES];
};

// ------------------------------------------------------------------ the talk
class Mind {
 public:
  People people;
  Pool pool;
  Fetch fetch;
  Rate rate = {};
  uint32_t refused = 0;                       // packets that were not from the box, or not for now

  Mind(Body& b, Listen& l) : body(b), listen(l) {}

  // `last`: where the box answered before the restart; port 0: nowhere.
  void begin(const Settings& s, const Address& last, Reason reason, uint16_t starts, bool trial,
             uint32_t now) {
    settings = s;
    id = ear_id(s.key);
    memcpy(first.ip, s.box, 4);
    first.port = s.port;
    box = last.port ? last : first;
    why = reason;
    begun = starts;
    on_trial = trial;
    begun_ms = alone_ms = now;
    say_hello(now);
  }
  bool talking() const { return talks; }

  // One packet came. In a flood nearly all of them end before the signature is reckoned.
  void hear(const uint8_t* packet, int n, const Address& from, uint32_t now) {
    Head h;
    if (gone || !head_of(packet, n, h) || h.ear != id || h.its != its || !fits(h) ||
        !is_signed(packet, n, settings.key, FROM_BOX)) { refused++; return; }
    if (h.kind == WHO) { say_hello(now); return; }            // the box was started again
    bool fresh = false;
    if (h.ours != ours) {                     // a WELCOME: a talk begins, or the box said it twice
      fresh = !talks;
      talks = true;
      sure = false;
      ours = h.ours;
      if (fresh) begin_talk(now);
    } else if (h.kind != WELCOME) {
      sure = true;
    }
    heard = h.count;
    good_ms = now;
    if (fresh || !(box == from)) { box = from; body.welcomed(box); }
    obey(h.kind, packet + HEAD_BYTES, n - HEAD_BYTES - TAG_BYTES, now);
  }

  // Often. `us`: the ear's clock.
  void turn(uint32_t now, uint32_t us) {
    if (gone) return;
    if (on_trial && since(now, begun_ms) >= TRIAL_MS) { on_trial = false; body.go_back(); return; }
    if (!talks) { look_for_the_box(now); return; }
    if (since(now, good_ms) >= SILENT_BOX_MS) { alone_ms = now; say_hello(now); return; }
    if (rate.on && since(now, rate_ms) >= LEASE_MS) rest();
    if (!body.online() || !finish(now)) return;               // in the order of their count
    if (tell || since(now, state_ms) >= STATE_MS) {
      if (say(STATE, write_state())) { tell = false; state_ms = now; }
    }
    go_on_with_the_update(now);
    send_waves(now, us);
  }
  // Only on our task, as everything here: a wave of somebody on the list.
  void take(const Heard& h, uint32_t now) {
    if (talks && rate.on && people.version) pool.keep(h, rate, now);
  }
  void left_out(uint32_t waves) { pool.lost += waves; }
  uint32_t sent() const { return went; }

 private:
  // Cheap, before the signature: may this packet say anything now? A talk is only over when a new
  // one has begun, so a hello or a welcome that somebody has recorded harms nobody.
  bool fits(const Head& h) const {
    if (h.kind == WHO) return talks && !h.ours;
    if (h.kind == WELCOME && h.ours && h.ours != ours) return !talks || !sure;
    return talks && h.ours == ours && h.count > heard;
  }
  void say_hello(uint32_t now) {
    rest();
    talks = sure = false;
    ours = heard = count = 0;
    const uint32_t old = its;
    while (its == old || !its) its = body.chance();
    tries = 0;
    was_online = false;
    next_ms = now;
  }
  void begin_talk(uint32_t now) {
    rounds = 0;
    told_lost = pool.lost;
    people.forget();                          // the box may count its lists anew
    pool.begin(now);
    waiting = 0;
    tell = true;
    if (on_trial) { on_trial = false; body.keep_this(); }
  }
  void rest() {
    if (rate.on) body.measure(false);
    rate = {};
  }
  void look_for_the_box(uint32_t now) {
    if (since(now, alone_ms) >= WIFI_ANEW_MS) {
      alone_ms = now;
      was_online = false;
      if (++rounds % 3) body.wifi_anew(); else body.restart(ALONE);
      return;
    }
    const bool online = body.online();
    if (online && !was_online) { asking_ms = next_ms = now; tries = 0; }
    was_online = online;
    if (!online || static_cast<int32_t>(now - next_ms) < 0) return;
    const int n = pack(HELLO, write_state());
    bool out = body.send(packet, n, box);
    if (!(box == first)) out = body.send(packet, n, first) || out;
    if (since(now, asking_ms) >= EVERYBODY_MS) {
      Address all = body.everybody();
      all.port = first.port;
      out = body.send(packet, n, all) || out;
    }
    if (!out) { next_ms = now + 100; return; }
    if (tries < 200) tries++;
    next_ms = now + (tries < 10 ? 1000 : tries < 20 ? 2000 : 5000);
  }

  void obey(uint8_t kind, const uint8_t* b, int n, uint32_t now) {
    switch (kind) {
      case LIST: {
        Part p;
        if (!read(b, n, p) || !people.part(p, b)) return;
        tell = true;                          // the box waits for its version
        body.listed();
        return;
      }
      case RATE: {
        Rate r;
        if (!read(b, n, r)) return;
        const bool was = rate.on;
        rate = r;
        rate_ms = now;
        if (was != r.on) {
          pool.begin(now);
          body.measure(r.on);
        }
        aim_ms = now - AIM_MS;
        return;
      }
      case UPDATE: {
        Update u;
        if (read(b, n, u)) fetch.begin(u, body.room(), now);
        return;
      }
      case PIECE: {
        Piece p;
        if (read(b, n, p) && !fetch.piece(p, body, now)) fetch.stop();
        return;
      }
      case FORGET:
        if (n) return;
        gone = true;
        memset(&settings, 0, sizeof(settings));
        body.forget();
        return;
      default: return;
    }
  }
  void go_on_with_the_update(uint32_t now) {
    if (!fetch.busy()) return;
    Give asks[GIVE_MAX];
    const int n = fetch.ask(asks, now);
    for (int i = 0; i < n; i++) say(GIVE, write(packet + HEAD_BYTES, asks[i]));
    const int all = fetch.check(body);
    if (!all) return;
    fetch.stop();
    if (all > 0) body.start_other();          // does not come back when all is well
  }

  // The packet of waves that found no room in the Wi-Fi a moment ago. False: it still finds none.
  bool finish(uint32_t now) {
    if (!waiting) return true;
    if (body.send(waves, waiting, box)) {
      went += waves_in;
      told_lost = lost_then;
    } else if (since(now, waiting_ms) < Pool::WAIT_MS) {
      return false;
    } else {
      pool.lost += waves_in;
    }
    waiting = 0;
    return true;
  }
  void send_waves(uint32_t now, uint32_t us) {
    if (!rate.on || !people.version) return;
    if (since(now, aim_ms) >= AIM_MS) {       // often: he may have got his place only now
      aim_ms = now;
      listen.aim(rate.beams, rate.many);
    }
    Wave out[Pool::FULL];
    const int many = pool.take(out, rate, now);
    if (!many) return;
    const uint32_t off = listen.clock.offset();
    const uint32_t lost = std::min<uint32_t>(pool.lost - told_lost, 65535);
    const Beat beat = listen.beacon();
    Waves w = {people.version, static_cast<uint64_t>(beat.high) << 32 | beat.low,
               beat.n ? beat.at + off : 0, us, static_cast<uint16_t>(lost)};
    int n = write(waves + HEAD_BYTES, w, many);
    for (int i = 0; i < many; i++) {
      out[i].at += off;
      n += write(waves + HEAD_BYTES + n, out[i]);
    }
    waiting = seal(waves, settings.key, FROM_EAR, head(WAVES), n);
    waves_in = many;
    waiting_ms = now;
    lost_then = pool.lost;
    finish(now);
  }

  int write_state() {
    State s = {};
    s.busy = BUSY_UNKNOWN;
    s.warm = WARMTH_UNKNOWN;
    body.look(s);
    s.program = PROGRAM;
    s.reason = why;
    if (on_trial) s.slot |= ON_TRIAL;
    s.starts = begun;
    s.measured = listen.measured();
    s.sent = went;
    s.lost = pool.lost;
    s.list = people.version;
    return write(packet + HEAD_BYTES, s);
  }
  Head head(Kind kind) { return {kind, id, its, ours, ++count}; }
  int pack(Kind kind, int bytes) {
    return seal(packet, settings.key, FROM_EAR, head(kind), bytes);
  }
  bool say(Kind kind, int bytes) { return body.send(packet, pack(kind, bytes), box); }

  Body& body;
  Listen& listen;
  Settings settings = {};
  Address first = {}, box = {};               // where the settings say it is, and where it is
  uint32_t id = 0, its = 0, ours = 0;         // the ear; the two numbers of this talk
  uint32_t count = 0, heard = 0;              // of our packets, and the box's last one
  Reason why = OTHER;
  uint16_t begun = 0;
  bool talks = false;
  bool sure = false;                          // the box has said more than WELCOME in this talk
  bool on_trial = false, was_online = false, tell = false, gone = false;
  int tries = 0, rounds = 0;
  uint32_t begun_ms = 0, alone_ms = 0, asking_ms = 0, next_ms = 0;
  uint32_t good_ms = 0, state_ms = 0, rate_ms = 0, aim_ms = 0;
  uint32_t went = 0, told_lost = 0, lost_then = 0, waiting_ms = 0;
  int waiting = 0, waves_in = 0;              // a packet of waves that could not go yet
  uint8_t packet[PACKET_MAX], waves[PACKET_MAX];
};

}  // namespace
}  // namespace ear
