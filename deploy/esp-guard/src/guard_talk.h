// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// The talking of the addition: the commands it reads, the lines it writes, and when.
//
// Pure logic like guard_radio.h, so that the Pi can test it. Three rules shape it. A line is one
// JSON object of at most 480 bytes, its end included, because the old program has to wait while
// a line of ours is on the wire: that is 42 ms at most. Every line is built so that it always
// fits, none is ever cut. And a number counts as told only after its line went out: what a lost
// line would have said is in the next one.
//
// A value that is not known is left out, never 0. Names come from the air: valid UTF-8 stays as
// it is, everything that could break a line or a screen becomes "?".
#pragma once
#include "guard_radio.h"

namespace guard {
namespace {

constexpr int LINE_LONGEST = 480;             // with its end; buffers have one place more
constexpr int ROW_LONGEST = 194;              // two rows fit into a line
constexpr int COMMAND_LONGEST = 47;
constexpr int BYTES_PER_S = 3000;             // of 11,520 that the line can carry
constexpr int FAST_BYTES_PER_S = 38000;       // of 46,080 that the faster line can carry: all of
                                              // ours together, about 200 raw waves a second
constexpr int ROSTER_ROWS = 2, BEACON_ROWS = 2, PROOF_ROWS = 4;   // in one line
constexpr int BEACON_POINTS = 12;             // access points in one round of guard_beacons
constexpr uint32_t SLOW_US = 40;              // our part for one frame: more is slow
constexpr int NO_TEMP = -1000;                // not known, in degrees
constexpr uint32_t PATIENCE_MS = 2000, QUICK_PATIENCE_MS = 150;
constexpr uint32_t CALM_MS = 3;               // a raw wave goes out when the old program wrote
                                              // nothing for so long: it often says one thing in
                                              // several pieces, and all of it comes first
constexpr uint32_t BEAM_MS = 5000;            // `guard beam` lasts so long
constexpr uint32_t PART_MS = 100;             // receipts that nobody can name are counted in parts
constexpr uint8_t PART = 15;                  // of a second: so many in each, 150 a second

// The speed of the line: 115,200 baud as always, or four times that for as long as the Pi asks.
constexpr uint32_t USUAL_BAUD = 115200, FAST_BAUD = 460800;
constexpr uint32_t FAST_MS = 10000;           // `guard fast` lasts so long
constexpr uint32_t UNSURE_MS = 1500;          // ... but this until it was heard at the new speed
constexpr uint32_t TURN_PATIENCE_MS = 100;    // the Pi holds its commands back meanwhile
// A change takes as long as our longest line at most (41.7 ms): what was written before must be
// out (the chip's own queue needs 11.1 ms), then our own line, then the silence. In ticks: a wait
// of n ends after n - 1 to n ms.
constexpr uint32_t STILL_MS = 9, OUT_MS = 6, SILENCE_MS = 26;

// ------------------------------------------------------------------ writing text
// Its pieces are kept out of line: written into every place that uses them they would make the
// program 14 KB bigger, and nothing here is in a hurry. The same for each kind of long line: what
// one of them needs of our stack must not lie below all the others, too.
#define GUARD_ONCE __attribute__((noinline))
class Text {
 public:
  explicit Text(char* out, int room = LINE_LONGEST) : from_(out), at_(out), end_(out + room) {}
  void raw(char c) { if (at_ < end_) *at_++ = c; else full_ = true; }
  GUARD_ONCE void raw(const char* s) { while (*s) raw(*s++); }
  void raw(const char* s, int n) { for (int i = 0; i < n; i++) raw(s[i]); }
  GUARD_ONCE void number(uint64_t n) {
    char digit[20];
    int k = 0;
    while (n > 0xffffffffu) { digit[k++] = static_cast<char>('0' + n % 10); n /= 10; }
    uint32_t small = static_cast<uint32_t>(n);
    do { digit[k++] = static_cast<char>('0' + small % 10); small /= 10; } while (small);
    while (k) raw(digit[--k]);
  }
  GUARD_ONCE void field(const char* name) { raw(",\""); raw(name); raw("\":"); }
  GUARD_ONCE void put(const char* name, uint64_t n) { field(name); number(n); }
  GUARD_ONCE void put(const char* name, int n) { field(name); value(n); }
  GUARD_ONCE void value(int n) {              // in a list
    if (n < 0) raw('-');
    number(static_cast<uint32_t>(n < 0 ? -n : n));
  }
  GUARD_ONCE void put(const char* name, uint32_t n) { put(name, static_cast<uint64_t>(n)); }
  GUARD_ONCE void put(const char* name, bool yes) { field(name); raw(yes ? "true" : "false"); }
  GUARD_ONCE void word(const char* name, const char* s) { field(name); raw('"'); raw(s); raw('"'); }
  void time(const char* name, uint64_t ms) {  // 317 years: 13 digits, so its room is known
    put(name, ms < 9999999999999u ? ms : static_cast<uint64_t>(9999999999999u));
  }
  GUARD_ONCE void hex(const uint8_t* b, int n) {
    for (int i = 0; i < n; i++) {
      raw("0123456789abcdef"[b[i] >> 4]);
      raw("0123456789abcdef"[b[i] & 15]);
    }
  }
  GUARD_ONCE void base64(const uint8_t* b, int n) {
    for (int i = 0; i < n; i += 3) {
      const uint32_t v = static_cast<uint32_t>(b[i] << 16 | (i + 1 < n ? b[i + 1] << 8 : 0) |
                                               (i + 2 < n ? b[i + 2] : 0));
      for (int k = 0; k < 4; k++)
        raw(i + k > n ? '=' : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                              [v >> (18 - 6 * k) & 63]);
    }
  }
  GUARD_ONCE void address(const uint8_t* m) {
    for (int i = 0; i < 6; i++) {
      if (i) raw(':');
      raw("0123456789ABCDEF"[m[i] >> 4]);
      raw("0123456789ABCDEF"[m[i] & 15]);
    }
  }
  GUARD_ONCE void mac(const char* name, const uint8_t* m) {
    field(name);
    raw('"');
    address(m);
    raw('"');
  }
  GUARD_ONCE void name(const char* field_name, const uint8_t* s, int n) {
    field(field_name);
    raw('"');
    for (int i = 0; i < n;) {
      const int k = whole(s + i, n - i);
      if (!k) { raw('?'); i++; continue; }
      if (s[i] == '"' || s[i] == '\\') raw('\\');
      for (int j = 0; j < k; j++) raw(static_cast<char>(s[i + j]));
      i += k;
    }
    raw('"');
  }
  int length() const { return static_cast<int>(at_ - from_); }
  bool longer(int from, int most) const { return full_ || length() - from > most; }
  void back(int length) { at_ = from_ + length; full_ = false; }
  int end(const char* s) { raw(s); raw('\n'); return full_ ? 0 : length(); }

 private:
  // How many bytes the character at `s` has, 0 for one that may not be shown: control
  // characters (also the ones above 127), half ones, too long ones, surrogates.
  static int whole(const uint8_t* s, int n) {
    const uint8_t a = s[0];
    if (a < 0x80) return a >= 0x20 && a != 0x7f;
    const int k = a >= 0xc2 && a <= 0xdf ? 2 : (a & 0xf0) == 0xe0 ? 3
                : a >= 0xf0 && a <= 0xf4 ? 4 : 0;
    if (!k || k > n) return 0;
    for (int i = 1; i < k; i++) if ((s[i] & 0xc0) != 0x80) return 0;
    const uint8_t b = s[1];
    if ((a == 0xc2 && b < 0xa0) || (a == 0xe0 && b < 0xa0) || (a == 0xed && b > 0x9f) ||
        (a == 0xf0 && b < 0x90) || (a == 0xf4 && b > 0x8f)) return 0;
    if (a == 0xe2 && b == 0x80 && (s[2] == 0xa8 || s[2] == 0xa9)) return 0;   // line ends too
    return k;
  }
  char *from_, *at_, *end_;
  bool full_ = false;
};

// The middle one of some strengths (at most 64).
inline int middle(const int8_t* v, int n) {
  int8_t s[64];
  if (n > 64) n = 64;
  for (int i = 0; i < n; i++) {
    int k = i;
    for (; k && s[k - 1] > v[i]; k--) s[k] = s[k - 1];
    s[k] = v[i];
  }
  return n ? s[n / 2] : 0;
}

// ------------------------------------------------------------------ the commands
enum class Verb : uint8_t {
  NONE, STATUS, ON, OFF, PROOF, TRACK, TRACK_OFF, MOTION, MOTION_OFF, OWN, KEEP, NARROW, QUICK,
  FAST, SLOW, WAVES, WAVES_OFF, BEAM
};
struct Command {
  Verb verb;
  bool named;                                 // a usable address was given
  uint8_t mac[6];
  uint8_t many, line[BEAMS];                  // the numbers of `guard beam`
  int8_t loudest;                             // of `guard waves on`, without a number INT8_MAX
};

inline bool read_address(const char* s, int n, uint8_t* mac) {
  if (n != 17) return false;
  for (int i = 0; i < 17; i++) {
    const char c = s[i];
    if (i % 3 == 2) { if (c != ':') return false; continue; }
    const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10
                : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    if (v < 0) return false;
    mac[i / 3] = static_cast<uint8_t>(i % 3 ? mac[i / 3] << 4 | v : v);
  }
  return device(mac);                         // a group or zero is nobody's address
}

// "12,3,40": one to BEAMS numbers of lines. How many, 0: that was something else.
inline uint8_t read_lines(const char* s, int n, uint8_t line[BEAMS]) {
  int many = 0, digits = 0, value = 0;
  for (int i = 0; i <= n; i++) {
    if (i < n && s[i] >= '0' && s[i] <= '9' && digits < 3) {
      value = value * 10 + s[i] - '0';
      digits++;
      continue;
    }
    if ((i < n && s[i] != ',') || !digits || value >= LINES || many == BEAMS) return 0;
    line[many++] = static_cast<uint8_t>(value);
    digits = value = 0;
  }
  return static_cast<uint8_t>(many);
}

// "-42": a strength in dBm, else 0.
inline int8_t read_strength(const char* s, int n) {
  int value = 0;
  if (n < 2 || n > 4 || s[0] != '-') return 0;
  for (int i = 1; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return 0;
    value = value * 10 + s[i] - '0';
  }
  return static_cast<int8_t>(value > 127 ? 0 : -value);
}

// NONE: it begins with guard, but is no command of ours. It is answered all the same.
inline Command read_command(const char* s, int n) {
  const char* word[5];
  int size[5], words = 0;
  for (int i = 0; i < n && words < 5;) {
    if (s[i] == ' ') { i++; continue; }
    word[words] = s + i;
    int k = 0;
    while (i < n && s[i] != ' ') { i++; k++; }
    size[words++] = k;
  }
  auto is = [&](int at, const char* w) {
    return at < words && static_cast<int>(strlen(w)) == size[at] &&
           !memcmp(word[at], w, static_cast<size_t>(size[at]));
  };
  Command c = {};
  if (!is(0, "guard") || words < 2 || words > 4) return c;
  if (words == 2) {
    c.verb = is(1, "status") ? Verb::STATUS : is(1, "on") ? Verb::ON : is(1, "off") ? Verb::OFF
           : is(1, "proof") ? Verb::PROOF : is(1, "keep") ? Verb::KEEP
           : is(1, "narrow") ? Verb::NARROW : is(1, "quick") ? Verb::QUICK
           : is(1, "fast") ? Verb::FAST : is(1, "slow") ? Verb::SLOW : Verb::NONE;
  } else if (is(1, "motion")) {
    if (words == 3 && is(2, "off")) c.verb = Verb::MOTION_OFF;
    else if (is(2, "on")) {
      c.verb = Verb::MOTION;
      c.named = words == 4 && read_address(word[3], size[3], c.mac);
    }
  } else if (is(1, "waves")) {
    c.loudest = words == 3 ? INT8_MAX : words == 4 ? read_strength(word[3], size[3]) : 0;
    if (is(2, "on") && c.loudest) c.verb = Verb::WAVES;
    else if (words == 3 && is(2, "off")) c.verb = Verb::WAVES_OFF;
  } else if (words == 3 && is(1, "beam")) {
    c.many = read_lines(word[2], size[2], c.line);
    if (c.many) c.verb = Verb::BEAM;
  } else if (words == 3 && is(1, "track") && is(2, "off")) {
    c.verb = Verb::TRACK_OFF;
  } else if (words == 3 && (is(1, "track") || is(1, "own"))) {
    c.verb = is(1, "own") ? Verb::OWN : Verb::TRACK;
    c.named = read_address(word[2], size[2], c.mac);
  }
  return c;
}

// Reads along with the old console and keeps the lines that begin with "guard ". It decides
// nothing about a byte: the old console has got it already.
struct Ear {
  // True: a whole line of ours is waiting.
  bool feed(const uint8_t* b, int n) {
    for (int i = 0; i < n; i++) {
      if (b[i] != '\n' && b[i] != '\r') {
        if (used < COMMAND_LONGEST) line[used] = static_cast<char>(b[i]);
        if (used <= COMMAND_LONGEST) used++;                  // one more: too long, skip it
        continue;
      }
      if (used >= 5 && used <= COMMAND_LONGEST && !memcmp(line, "guard", 5) &&
          (used == 5 || line[5] == ' ') && waiting < QUEUE) {
        const int at = (first + waiting) % QUEUE;
        memcpy(queue[at], line, used);
        size[at] = used;
        waiting++;
      }
      used = 0;
    }
    return waiting > 0;
  }
  // The next one, with a 0 at its end; its length, -1 for none.
  int next(char out[COMMAND_LONGEST + 1]) {
    if (!waiting) return -1;
    const int n = size[first];
    memcpy(out, queue[first], static_cast<size_t>(n));
    out[n] = 0;
    first = static_cast<uint8_t>((first + 1) % QUEUE);
    waiting--;
    return n;
  }
  static constexpr int QUEUE = 4;
  char line[COMMAND_LONGEST] = {}, queue[QUEUE][COMMAND_LONGEST] = {};
  uint8_t used = 0, first = 0, waiting = 0, size[QUEUE] = {};
};

// ------------------------------------------------------------------ sending
// After a line of n bytes the next one of ours begins n/3 ms after the first one began. So the old
// program always finds gaps at least twice as long as our lines. On the faster line, which needs a
// quarter of the time for them, there is room for extra ones (the waves of everybody): the next
// line begins n/38 ms later, and all other kinds together get the same 3,000 bytes a second as
// always. An extra line that was just going out does not cost them any of that: whoever had to wait
// for its gap may be sooner the next time. The gaps are short then, but nobody waits longer: an old
// write waits for one line of ours, 10.4 ms at this speed, and the raw waves, which are nearly all
// of these bytes, only go out while the old program is silent (CALM_MS).
struct Pace {
  uint32_t from = 0, free = 0;                // the next usual line; the next one of any kind
  bool fast = false;                          // the line has the fast speed
  static constexpr uint32_t LONGEST = 1000;                   // more is an old, not a new time
  static constexpr uint32_t GAP = (LINE_LONGEST * 1000 + FAST_BYTES_PER_S - 1) / FAST_BYTES_PER_S;
  uint32_t wait(uint32_t now, bool extra = false) const {
    const uint32_t usual = until(from, now), any = until(free, now);
    return extra || any > usual ? any : usual;
  }
  bool may(uint32_t now, bool extra = false) const { return wait(now, extra) == 0; }
  void sent(uint32_t now, int bytes, bool extra = false) {
    free = now + time(bytes, fast ? FAST_BYTES_PER_S : BYTES_PER_S);
    if (!extra) from = (fast && now - from <= GAP ? from : now) + time(bytes, BYTES_PER_S);
  }

 private:
  static uint32_t until(uint32_t then, uint32_t now) {
    return then - now <= LONGEST ? then - now : 0;
  }
  static uint32_t time(int bytes, int per_s) {
    return static_cast<uint32_t>((bytes * 1000 + per_s - 1) / per_s);
  }
};

// One whole line of ours, with one call, only after an end of line of the old program. False:
// it could not go out in time (or not whole) and is given up.
// Port: uint32_t now(); void rest(uint32_t ms); bool take(uint32_t ms); void give();
//       bool may(): end of line and driver there; int write(const char*, int);
// `last`: only when every byte before it has gone out; bool still(uint32_t ms) says so. An old
// program can have a long sending queue in the driver. Behind its bytes our raw waves would keep
// that queue full, and its next write would wait for all that we have put into it.
template <class Port>
bool say(Port& p, Pace& pace, const char* line, int n, uint32_t patience_ms, bool extra = false,
         bool last = false) {
  const uint32_t began = p.now();
  for (;;) {
    if (pace.may(p.now(), extra) && p.take(20)) {
      const uint32_t at = p.now();
      const bool ours = p.may() && (!last || p.still(0));
      const int wrote = ours ? p.write(line, n) : 0;
      p.give();
      if (ours) { pace.sent(at, n, extra); return wrote == n; }
    }
    if (p.now() - began >= patience_ms) return false;
    p.rest(5);
  }
}

// Another speed for the line. `line` says at the old speed which one comes; when its last byte is
// out the speed changes, and then nobody speaks for SILENCE_MS, so that the other side can follow.
// All of it lies between take() and give(): no byte of the old program is under way at the change,
// none is written until it is over, and who wants to write waits no longer than for a line of ours.
// NOT_NOW: the line was busy all the time, or not out in time; nothing was changed. NOT_OURS: the
// line has not the speed that we know of, so somebody else has set it; nothing was changed or said.
// Port, besides what say() needs: bool has(uint32_t baud); bool still(uint32_t ms): waits until the
//       last byte is out; bool speed(uint32_t baud).
enum class Turned : uint8_t { DONE, NOT_NOW, NOT_OURS };
template <class Port>
Turned turn_line(Port& p, Pace& pace, const char* line, int n, uint32_t from, uint32_t to) {
  const uint32_t began = p.now();
  for (;;) {
    if (p.take(20)) {
      const uint32_t at = p.now();
      Turned turned = Turned::NOT_NOW;
      bool said = false;
      if (p.may()) {
        if (!p.has(from)) {
          turned = Turned::NOT_OURS;
        } else if (p.still(STILL_MS)) {
          said = p.write(line, n) > 0;
          if (said && p.still(OUT_MS) && p.speed(to)) {
            turned = Turned::DONE;
            p.rest(SILENCE_MS);
          }
        }
      }
      p.give();
      if (said) pace.sent(at, n);
      if (said || turned == Turned::NOT_OURS) return turned;
    }
    if (p.now() - began >= TURN_PATIENCE_MS) return Turned::NOT_NOW;
    p.rest(5);
  }
}

// Now by both of our clocks: the ticks, and the time since the start in ms. Our task is the last
// one of all, so others can run between the two questions, and then the two would not belong
// together: asked again until no tick has passed in between.
template <class Ticks, class Up>
uint32_t one_moment(Ticks ticks, Up up, uint64_t& since_start) {
  for (;;) {
    const uint32_t now = ticks();
    since_start = up();
    if (ticks() == now) return now;
  }
}

// ------------------------------------------------------------------ the short lines
// Whole degrees C from the system's reading and the factory's correction in tenths, as the system's
// own driver reckons them. Outside of what the sensor can measure it is no temperature.
inline int chip_degrees(int raw, int tenths) {
  const int warm = raw * 10 - tenths, whole = (warm + (warm < 0 ? -5 : 5)) / 10;
  return whole < -40 || whole > 125 ? NO_TEMP : whole;
}

// ------------------------------------------------------------------ the way of a frame in the chip
// Wi-Fi's interrupt hands every received frame on through a table of functions, and where that table
// lies stands in one word of the memory that belongs to the chip's own code. It is written when Wi-Fi
// begins and never again. On the real board it was found overwritten after hours of measuring waves
// (27 Dec 2026: 0x01833136 in place of an address; another project with this chip fell at the same
// instruction with a 0), and with the next frame everything stands still. Who writes there is not
// known. So each frame looks at the word first, and what stood there is put back. M: the memory.
struct Handed {
  uint32_t good, hand;                        // the table, and whom it names for a frame; 0: unknown
  uint32_t mended, misread;                   // so often it was wrong, and only for one look
  uint32_t was, beside[4];                    // what stood there, two words before it and two after

  GUARD_TINY static bool is_memory(uint32_t a) {
    return a - 0x3FC88000 < 0x68000 && !(a & 3);
  }
  GUARD_TINY static bool is_code(uint32_t a) {
    return a - 0x40370000 < 0x70000 || a - 0x42000000 < 0x2000000 || a - 0x40000000 < 0x60000;
  }
  template <class M> GUARD_TINY bool fits(uint32_t table) const {
    if (!is_memory(table)) return false;
    const uint32_t its = M::at(table + 4);
    return hand ? its == hand : is_code(its);
  }
  template <class M> GUARD_TINY void look(uint32_t word) {
    const uint32_t now = M::at(word);
    if (now == good && now) return;           // always
    if (fits<M>(now)) {                       // Wi-Fi has just begun, or begun anew
      good = now;
      hand = M::at(now + 4);
      return;
    }
    if (!good || !fits<M>(good)) return;      // nothing better is known
    if (M::at(word) == good) { misread++; return; }
    was = now;
    for (uint32_t k = 0; k < 2; k++) {
      beside[k] = M::at(word - 8 + 4 * k);
      beside[2 + k] = M::at(word + 4 + 4 * k);
    }
    mended++;
    M::put(word, good);
  }
};

// ------------------------------------------------------------------ a block before it is taken
// What the chip receives it writes into blocks: a head of 44 bytes, then the wave (the head says how
// many bytes of it), 4 bytes with the length of the frame, the frame. Beside each block stands how many
// bytes the chip has written there. The library copies "written - 44 - wave" bytes of it, and it never
// asks whether that is less than nothing. It is, when the head announces a wave that is not there: then
// the copy takes 4 GB, over everything that lies behind it, until somebody stumbles over what it has
// destroyed. Read in the library's machine code and played with it in the emulator (1 Jan 2027); the
// notes of the real board's falls name the same places, and so do those of somebody else's board
// (espressif/esp-csi, pull request 273). No version of the library asks.
//
// So every block is looked at before the library gets it. A short one goes back to the chip, as the
// library itself does it with a broken frame. No wave is lost by that: there is none in it. The same for
// two more that the library could not bear, and that the chip should never write: more in a block than it
// has room for, and a last block of several with nothing in it. M: the memory.
struct Blocks {
  static constexpr uint32_t HEAD = 44, LENGTH = 4, WAVE_AT = 28;
  uint32_t shorts;                            // so many went back
  uint32_t many, word, first, second, head;   // the last one: its blocks; what stands beside the first of
  uint32_t plain, behind, later;              // them; its first two words (how it was sent) and the one
                                              // with the wave's length; then where the frame's length would
                                              // be without a wave, and with the announced one; and `head`
                                              // a moment later
  uint32_t odd, odd_word, odd_head, odd_behind;               // long enough, but the frame says another
                                              // length than the chip has written (body()): only counted
  static constexpr uint32_t room(uint32_t word) { return word & 0xfff; }
  static constexpr uint32_t written(uint32_t word) { return word >> 12 & 0xfff; }
  static constexpr uint32_t wave(uint32_t head) { return ((head >> 8 & 0x3ff) + 3) & ~3u; }
  // So much of a frame does the chip write: without the 4 bytes of its check sum, and up to the next
  // whole word (seen on the real board, 2 Jan 2027).
  static constexpr uint32_t body(uint32_t length) { return ((length & 0xfff) - 1) & ~3u; }

  // at, last: what stands beside the first and the last block of a frame: {how much room it has, how much
  // is written, whose it is; where it lies; the next one}.
  template <class M> GUARD_TINY bool whole(uint32_t at, uint32_t last, uint32_t blocks) {
    const uint32_t beside = M::at(at), there = written(beside), block = M::at(at + 4);
    const uint32_t before = HEAD + LENGTH + wave(M::at(block + WAVE_AT));       // the frame
    const uint32_t says = M::at(block + before - LENGTH), state = says >> 24;
    // Of a frame that the radio could not read the library takes the head alone, or nothing.
    if (there < before) return state == 0x40 || (state & 0xf8) == 0x78;
    if (there > room(beside)) return false;
    if (blocks != 1) {
      const uint32_t end = M::at(last);
      return written(end) && written(end) <= room(end);
    }
    if (!state && there - before != body(says)) {
      odd_word = beside;
      odd_head = M::at(block + WAVE_AT);
      odd_behind = says;
      odd++;
    }
    return true;
  }
  template <class M> GUARD_TINY void note(uint32_t at, uint32_t blocks) {
    const uint32_t block = M::at(at + 4);
    many = blocks;
    word = M::at(at);
    first = M::at(block);
    second = M::at(block + 4);
    head = M::at(block + WAVE_AT);
    plain = M::at(block + HEAD);
    behind = M::at(block + HEAD + wave(head));
  }
  uint32_t news() const { return shorts + odd; }              // changes when there is something to tell
};

struct Status {
  bool on, motion, csi, wide, trial, waves;
  uint8_t ch;                                 // 0: we do not hear at the moment
  uint64_t up;
  uint32_t seen, lost, late, free, stack;
  Times took;                                 // our part in the Wi-Fi task ...
  uint32_t cycles;                            // ... and how many cycles a microsecond has
  int idle;                                   // -1: not known
  int temp;                                   // degrees, or NO_TEMP
  const uint8_t* track;                       // or null
  const char *why, *boot;                     // or null
  const Handed* handed;                       // or null
  uint32_t rest;                              // seconds until waves are allowed again after a crash
};

GUARD_ONCE inline void write_word(Text& t, uint32_t v) {
  const uint8_t b[4] = {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                        static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
  t.raw('"');
  t.hex(b, 4);
  t.raw('"');
}
inline int write_status(char* out, const Status& s) {
  Text t(out);
  t.raw("{\"t\":\"guard_status\",\"v\":1");
  t.put("on", s.on);
  if (s.on || s.ch) t.put("ch", static_cast<uint32_t>(s.ch));
  t.time("up", s.up);
  t.put("seen", s.seen);
  t.put("lost", s.lost);
  t.field("track");
  t.raw('"');
  if (s.track) t.address(s.track);
  t.raw('"');
  t.put("motion", s.motion);
  t.put("csi", s.csi);
  t.put("waves", s.waves);
  t.put("free", s.free);
  if (s.temp != NO_TEMP) t.put("temp", s.temp);
  if (s.trial) t.put("trial", true);
  t.put("wide", s.wide);
  if (s.why && *s.why) t.word("why", s.why);
  if (s.boot && *s.boot) t.word("boot", s.boot);
  if (s.rest) t.put("rest", s.rest);
  t.put("late", s.late);
  if (s.on && s.cycles) {
    t.put("cb", (s.took.longest + s.cycles - 1) / s.cycles);
    if (s.took.looked) {
      const uint64_t all = static_cast<uint64_t>(s.cycles) * s.took.looked;
      t.put("avg", static_cast<uint32_t>((s.took.sum * 10ull + all / 2) / all));
    }
    t.put("slow", s.took.slow);
    t.put("looked", s.took.looked);
  }
  if (s.on && s.idle >= 0) t.put("idle", s.idle);
  t.put("stack", s.stack);
  if (s.handed && (s.handed->mended || s.handed->misread)) {
    t.raw(",\"mended\":[");
    t.number(s.handed->mended);
    t.raw(',');
    t.number(s.handed->misread);
    for (int k = -1; k < 4; k++) {            // what was found there, and beside it
      t.raw(',');
      write_word(t, k < 0 ? s.handed->was : s.handed->beside[k]);
    }
    t.raw(']');
  }
  return t.end("}");
}

// What struct Blocks has found. The Wi-Fi task may write while this is read: then the words of two
// short blocks may stand beside each other, never more.
GUARD_ONCE inline int write_blocks(char* out, const Blocks& b, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_blocks\"");
  t.time("up", up);
  t.put("short", b.shorts);
  if (b.shorts) {
    t.raw(",\"last\":[");
    t.number(b.many);
    const uint32_t words[] = {b.word, b.first, b.second, b.head, b.plain, b.behind, b.later};
    for (const uint32_t v : words) { t.raw(','); write_word(t, v); }
    t.raw(']');
  }
  t.put("odd", b.odd);
  if (b.odd) {
    const uint32_t words[] = {b.odd_word, b.odd_head, b.odd_behind};
    for (int k = 0; k < 3; k++) { t.raw(k ? "," : ",\"one\":["); write_word(t, words[k]); }
    t.raw(']');
  }
  return t.end("}");
}

// The speed of the line. Said twice for each change: at the old speed, and then at the new one.
inline int write_speed(char* out, uint32_t baud, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_line\"");
  t.time("up", up);
  t.put("baud", baud);
  return t.end("}");
}

// `kinds`: the kinds of frames that came completely all the time (see complete()). The numbers
// of the others are not known and left out.
inline int write_count(char* out, const Counts& now, const Counts& before, uint32_t ms, int ch,
                       uint64_t up, uint32_t kinds = 7, int temp = NO_TEMP) {
  if (!ms) return 0;
  const bool mgmt = kinds & 1, ctrl = kinds & 2, data = kinds & 4;
  Text t(out);
  t.raw("{\"t\":\"guard_count\"");
  t.time("up", up);
  if (ch) t.put("ch", ch);
  t.put("ms", ms);
  if (mgmt) t.put("mgmt", now.mgmt - before.mgmt);
  if (data) t.put("data", now.data - before.data);
  if (ctrl) t.put("ctrl", now.ctrl - before.ctrl);
  t.put("bytes", now.bytes - before.bytes);
  if (mgmt) t.put("beacon", now.beacon - before.beacon);
  t.put("retry", now.retry - before.retry);
  if (mgmt) {
    t.put("deauth", now.deauth - before.deauth);
    t.put("disassoc", now.disassoc - before.disassoc);
    t.put("auth", now.auth - before.auth);
    t.put("assoc", now.assoc - before.assoc);
  }
  if (ctrl) {
    t.put("rts", now.rts - before.rts);
    t.put("cts", now.cts - before.cts);
    const uint32_t us = now.nav_us - before.nav_us;           // may go back a little: CF-End
    t.put("nav_ms", us > 0x7fffffff ? 0 : (us + 500) / 1000);
    t.put("nav_max", now.nav_max);
  }
  if (temp != NO_TEMP) t.put("temp", temp);
  return t.end("}");
}

// What was heard in a tenth of a second, for a picture that moves. It says the kinds of frames that
// came; a kind that the driver was not asked for is simply not among them.
struct Heard { uint32_t mgmt, data, ctrl, bytes, kicks; };
inline Heard heard_by(const Counts& c) {
  return {c.mgmt, c.data, c.ctrl, c.bytes, c.deauth + c.disassoc};
}
inline int write_live(char* out, const Heard& now, const Heard& before, uint32_t ms, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_live\"");
  t.time("up", up);
  t.put("ms", ms);
  t.put("m", now.mgmt - before.mgmt);
  t.put("d", now.data - before.data);
  t.put("c", now.ctrl - before.ctrl);
  t.put("b", now.bytes - before.bytes);
  if (now.kicks != before.kicks) t.put("k", now.kicks - before.kicks);
  return t.end("}");
}

inline int write_track(char* out, const uint8_t* mac, uint32_t ms, int n, const int8_t* rssi,
                       int values, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_track\"");
  t.mac("m", mac);
  t.put("ms", ms);
  t.put("n", n);
  if (n > 0 && values > 0) {
    int most = rssi[0];
    for (int i = 1; i < values; i++) if (rssi[i] > most) most = rssi[i];
    t.put("rssi", middle(rssi, values));
    t.put("max", most);
  }
  t.time("up", up);
  return t.end("}");
}

inline int write_motion(char* out, const uint8_t* bssid, int n, int score, int rssi,
                        uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_motion\"");
  t.mac("b", bssid);
  t.put("n", n);
  t.put("score", n > 0 ? score : 0);
  if (n > 0) t.put("rssi", rssi);
  t.time("up", up);
  return t.end("}");
}

// The answer to `guard proof` when nothing is kept, also while the addition is off.
inline int write_no_proof(char* out, uint16_t id, uint64_t up) {
  Text t(out);
  t.raw("{\"t\":\"guard_proof\"");
  t.put("id", static_cast<uint32_t>(id));
  t.raw(",\"part\":0,\"of\":1,\"why\":\"asked\"");
  t.time("up", up);
  return t.end(",\"frames\":[]}");
}

// ------------------------------------------------------------------ the long ones
// A series is planned once: which places, in how many lines. Then it is written part by part.
// A place that got another owner in the meantime is left out: it is told the next time.
struct Series {
  int part = 0, parts = 0;                    // parts 0: nothing to send
  bool open() const { return part < parts; }
  void begin(int of) { part = 0; parts = of; }
  void close() { part = parts = 0; }
};

struct Rosters {                              // everybody who was heard in the last 5 minutes
  int plan(Radio& radio, uint32_t now, uint64_t up_now) {
    r = &radio;
    at = now;
    up = up_now;
    more = left_out(radio);
    uint8_t rank[ROWS];                       // 0: not in the list
    for (int i = 0; i < ROWS; i++) {
      rank[i] = i < POINT_PLACES ? rank_of_point(i) : rank_of_station(i - POINT_PLACES);
      gens[i] = i < POINT_PLACES ? radio.ap[i].v.gen : radio.st[i - POINT_PLACES].v.gen;
    }
    follow_moves();
    rows = 0;
    for (int k = 1; k <= RANKS; k++)
      for (int i = 0; i < ROWS; i++) if (rank[i] == k) list[rows++] = static_cast<uint8_t>(i);
    return rows ? (rows + ROSTER_ROWS - 1) / ROSTER_ROWS : 1;
  }
  GUARD_ONCE int write(char* out, int part) {
    Text t(out);
    t.raw("{\"t\":\"wifi_roster\"");
    t.time("uptime_ms", up);
    t.put("part", part);
    t.put("of", rows ? (rows + ROSTER_ROWS - 1) / ROSTER_ROWS : 1);
    if (more > 0) t.put("more", more);
    t.raw(",\"stations\":[");
    bool first = true;
    for (int k = 0; k < ROSTER_ROWS; k++) {
      told[k] = {};
      const int i = part * ROSTER_ROWS + k;
      if (i >= rows) continue;
      const int before = t.length();
      if (!first) t.raw(',');
      const int from = t.length();
      bool ok = row(t, list[i], told[k], true);
      if (ok && t.longer(from, ROW_LONGEST)) {
        t.back(from);
        ok = row(t, list[i], told[k], false);
      }
      if (ok) first = false; else { t.back(before); told[k] = {}; }
    }
    return t.end("]}");
  }
  void said(int part) {
    for (int k = 0; k < ROSTER_ROWS; k++) {
      const int i = part * ROSTER_ROWS + k;
      if (i < rows && told[k].used) last[list[i]] = told[k];
    }
  }

  static constexpr int ROWS = POINT_PLACES + STATION_PLACES;  // access points first
  struct Last {                               // what the last roster has told of this place
    uint32_t key, n;
    uint16_t enc, to, probes;
    uint8_t gen, used;                        // used: 1 told in this place, 2 came along
  };
  Radio* r = nullptr;
  uint32_t at = 0;
  uint64_t up = 0;
  int rows = 0, more = 0;
  uint8_t list[ROWS] = {}, gens[ROWS] = {};
  Last last[ROWS] = {}, told[ROSTER_ROWS] = {};

 private:
  static constexpr int RANKS = 5;
  uint8_t rank_of_point(int i) const {
    Point p;
    if (!r->pkey[i] || !r->ap[i].copy(p) || over(at - p.last_ms)) return 0;
    return r->mine(p.head + 10) ? 1 : 2;
  }
  uint8_t rank_of_station(int i) const {
    Station s;
    if (!r->skey[i] || !r->st[i].copy(s) || over(at - s.sign_ms)) return 0;
    if (r->point_of(s.mac) >= 0) return 0;    // it turned out to be an access point
    return s.flags & OWN ? 3 : s.flags & BONDED ? 4 : 5;
  }
  // An age with its highest bit set belongs to a frame that came after `at` was fixed.
  static bool over(uint32_t age) { return age > FORGET_MS && age <= 0x7fffffff; }
  // A newcomer that settled has changed its place: what was told of it goes along, else its
  // frames would be told twice.
  void follow_moves() {
    follow_moves(0, POINTS, POINT_PLACES, r->pkey);
    follow_moves(POINT_PLACES, POINT_PLACES + STATIONS, ROWS, r->skey);
  }
  // The places from `first` on; the newcomers' ones begin at `fresh`. Only for a settled one the
  // key is looked at here: a newcomer may be moving at this moment, then it is still needed.
  void follow_moves(int first, int fresh, int end, const uint32_t* keys) {
    for (int i = first; i < end; i++) {
      Last& l = last[i];
      const uint32_t key = keys[i - first];
      if (l.used && l.gen == gens[i] && (i >= fresh || l.key == key)) continue;
      l = {};
      if (i >= fresh || !key) continue;
      for (int k = fresh; k < end; k++)
        if (last[k].used && last[k].key == key && last[k].gen != gens[k]) {
          l = last[k];
          l.gen = gens[i];
          l.used = 2;
          last[k] = {};
          break;
        }
    }
  }
  // What was told of the one who is in this place now. `gen` alone does not tell: it has 8 bits,
  // and in a flood a place can get its 256th new owner between two rosters. Nor does the key:
  // who was pushed out and came back counts from zero again. Then a number is smaller than
  // before, or grew by more than the frames did. `to` may run over, so it is asked only once.
  Last told_of(int place, const Last& now) const {
    const Last& l = last[place];
    const uint32_t more = now.n - l.n;
    const bool goes_on = l.used && l.gen == now.gen && l.key == now.key && now.n >= l.n
        && static_cast<uint16_t>(now.enc - l.enc) <= more
        && static_cast<uint16_t>(now.probes - l.probes) <= more && (l.used == 1 || now.to >= l.to);
    return goes_on ? l : Last{};
  }
  bool row(Text& t, int place, Last& now, bool with_name) {
    if (place < POINT_PLACES) {
      Point p;
      if (!r->ap[place].copy(p) || p.gen != gens[place]) return false;
      now = {r->key(p.head + 10), p.n, 0, 0, 0, p.gen, 1};
      const Last old = told_of(place, now);
      t.raw("{\"mac\":\"");
      t.address(p.head + 10);
      t.raw("\",\"ap\":true");
      t.put("rssi", p.beacons ? strength(p) : p.last_rssi);
      if (p.ch) t.put("channel", static_cast<uint32_t>(p.ch));
      if (p.ssid_len && with_name) t.name("ssid", p.ssid, p.ssid_len);
      if (p.flags & TOLD) t.put("open", (p.flags & OPEN) != 0);
      t.put("n", p.n - old.n);
      t.put("ago", since(at, p.last_ms) / 1000);
      t.raw('}');
      return true;
    }
    Station s;
    if (!r->st[place - POINT_PLACES].copy(s) || s.gen != gens[place]) return false;
    now = {r->key(s.mac), s.n, s.enc, s.to, s.probes, s.gen, 1};
    const Last old = told_of(place, now);
    t.raw("{\"mac\":\"");
    t.address(s.mac);
    t.raw("\",\"ap\":false");
    if (s.n) t.put("rssi", middle(s.rssi, s.n < STRENGTHS ? static_cast<int>(s.n) : STRENGTHS));
    if (r->ch) t.put("channel", static_cast<uint32_t>(r->ch));
    if (s.flags & BONDED) {
      t.mac("bssid", s.bssid);
      Point p;
      const int i = with_name ? r->point_of(s.bssid) : -1;
      if (i >= 0 && r->ap[i].copy(p) && p.ssid_len && same(p.head + 10, s.bssid))
        t.name("ssid", p.ssid, p.ssid_len);
    }
    t.put("n", s.n - old.n);
    t.put("d", static_cast<uint32_t>(static_cast<uint16_t>(s.enc - old.enc)));
    t.put("p", static_cast<uint32_t>(static_cast<uint16_t>(s.probes - old.probes)));
    t.put("to", static_cast<uint32_t>(static_cast<uint16_t>(s.to - old.to)));
    t.put("ago", since(at, s.n ? s.last_ms : s.sign_ms) / 1000);
    t.raw('}');
    return true;
  }

 public:
  static int strength(const Point& p) {       // of its beacons
    return middle(p.rssi, p.beacons < STRENGTHS ? static_cast<int>(p.beacons) : STRENGTHS);
  }
};

struct Beaconing {                            // beacons heard, of those that must have been sent
  // Begins a window for everybody, without telling anything: at the start and after a change of
  // the channel.
  void restart(Radio& radio, uint32_t now) {
    r = &radio;
    from = now;
    deaf = 0;
    rows = 0;
    for (int i = 0; i < POINT_PLACES; i++) {
      Point p;
      uint32_t heard, want;
      w[i] = {};
      if (radio.pkey[i] && radio.ap[i].copy(p)) wanted(p, w[i], now, 0, 0, heard, want);
    }
  }
  int plan(Radio& radio, uint32_t now, uint64_t up_now) {
    r = &radio;
    up = up_now;
    end = now;
    ch = radio.ch;
    rows = known = 0;
    int8_t strong[POINT_PLACES];
    uint8_t place[POINT_PLACES];
    int found = 0;
    for (int i = 0; i < POINT_PLACES; i++) {
      Point p;
      if (!radio.pkey[i] || !radio.ap[i].copy(p)) { w[i] = {}; continue; }
      if (since(now, p.last_ms) > FORGET_MS) continue;
      known++;
      if (!(p.flags & SEEN_BEACON)) continue;
      const bool own = radio.mine(p.head + 10);
      if (!own && ch && p.ch != ch) { skip(p, i); continue; }
      const int s = own ? 127 : Rosters::strength(p);         // own ones first
      int k = found++;
      for (; k && strong[k - 1] < s; k--) { strong[k] = strong[k - 1]; place[k] = place[k - 1]; }
      strong[k] = static_cast<int8_t>(s);
      place[k] = static_cast<uint8_t>(i);
    }
    for (int k = 0; k < found; k++) {
      Point p;
      if (!radio.ap[place[k]].copy(p)) continue;
      if (rows == BEACON_POINTS) { skip(p, place[k]); continue; }
      Row& row = list[rows++];
      row.place = place[k];
      row.next = w[place[k]];
      row.counted = wanted(p, row.next, now, now - from, deaf, row.heard, row.want);
    }
    return rows ? (rows + BEACON_ROWS - 1) / BEACON_ROWS : 1;
  }
  GUARD_ONCE int write(char* out, int part) {
    Text t(out);
    t.raw("{\"t\":\"guard_beacons\"");
    t.time("up", up);
    if (ch) t.put("ch", static_cast<uint32_t>(ch));
    t.put("part", part);
    t.put("of", rows ? (rows + BEACON_ROWS - 1) / BEACON_ROWS : 1);
    int here = 0;                             // which rows of this part are still true
    Point p[BEACON_ROWS];
    const Row* row[BEACON_ROWS];
    for (int i = part * BEACON_ROWS; i < rows && i < (part + 1) * BEACON_ROWS; i++)
      if (r->ap[list[i].place].copy(p[here]) && p[here].gen == list[i].next.gen)
        row[here++] = &list[i];
    if (known > here) t.put("more", known - here);
    t.raw(",\"aps\":[");
    for (int k = 0; k < here; k++) {
      if (k) t.raw(',');
      const int from_byte = t.length();
      line(t, p[k], *row[k], true);
      if (t.longer(from_byte, ROW_LONGEST)) {
        t.back(from_byte);
        line(t, p[k], *row[k], false);
      }
    }
    return t.end("]}");
  }
  // All or nothing: the reader needs every part of a round. When one was lost, the next round
  // tells about both.
  void said(int part) {
    if ((part + 1) * BEACON_ROWS < rows) return;
    for (int i = 0; i < rows; i++) w[list[i].place] = list[i].next;
    from = end;
    deaf = 0;
  }

  struct Row { uint32_t heard, want; Window next; uint8_t place; bool counted; };
  Radio* r = nullptr;
  uint64_t up = 0;
  uint32_t from = 0, end = 0;
  uint32_t deaf = 0;                          // ms of this window in which we did not listen
  int rows = 0, known = 0;
  uint8_t ch = 0;
  Window w[POINT_PLACES] = {};
  Row list[BEACON_POINTS] = {};

 private:
  void skip(const Point& p, int i) {          // not told: its window begins anew all the same
    uint32_t heard, want;
    wanted(p, w[i], end, end - from, deaf, heard, want);
  }
  void line(Text& t, const Point& p, const Row& row, bool with_name) const {
    t.raw("{\"b\":\"");
    t.address(p.head + 10);
    t.raw('"');
    if (p.ssid_len && with_name) t.name("ssid", p.ssid, p.ssid_len);
    if (row.heard) t.put("rssi", Rosters::strength(p));
    t.put("n", row.heard < 99999 ? row.heard : 99999u);
    if (row.counted) t.put("want", row.want);
    if (p.iv) t.put("iv", static_cast<uint32_t>(p.iv));
    t.put("seq", static_cast<uint32_t>(le16(p.head + 22) >> 4));
    t.field("tsf");
    t.raw('"');
    t.number(le64(p.head + 24));
    t.raw('"');
    const uint32_t age = end - p.at_ms;       // a beacon after the end of the window: below 0
    t.time("at", age > 0x7fffffff ? up + (0u - age) : up > age ? up - age : 0);
    if (p.jumps) t.put("jumps", static_cast<uint32_t>(p.jumps));
    t.raw('}');
  }
};

struct Proofs {                               // the two rings of kept frames
  int plan(Radio& radio, uint32_t now, uint64_t up_now, bool by_itself = false) {
    r = &radio;
    at = now;
    up = up_now;
    burst = by_itself;
    id = static_cast<uint16_t>(id == 65535 ? 1 : id + 1);
    radio.frozen = 1;                         // else a storm replaces them while they are sent
    fence();
    rows = 0;
    uint32_t age[2 * KEPT];
    for (int i = 0; i < 2 * KEPT; i++) {
      const Kept& k = kept(i).v;
      if (!k.len) continue;
      const uint32_t a = since(now, k.ms);
      int p = rows++;
      for (; p && (age[p - 1] < a || (age[p - 1] == a && later(list[p - 1], i))); p--) {
        age[p] = age[p - 1];
        list[p] = list[p - 1];
      }
      age[p] = a;
      list[p] = static_cast<uint8_t>(i);
    }
    return rows ? (rows + PROOF_ROWS - 1) / PROOF_ROWS : 1;
  }
  GUARD_ONCE int write(char* out, int part) {
    Text t(out);
    t.raw("{\"t\":\"guard_proof\"");
    t.put("id", static_cast<uint32_t>(id));
    t.put("part", part);
    t.put("of", rows ? (rows + PROOF_ROWS - 1) / PROOF_ROWS : 1);
    t.word("why", burst ? "burst" : "asked");
    t.time("up", up);
    t.raw(",\"frames\":[");
    bool first = true;
    for (int i = part * PROOF_ROWS; i < rows && i < (part + 1) * PROOF_ROWS; i++) {
      Kept k;
      if (!kept(list[i]).copy(k) || k.len < KICK_HEAD - 2 || k.len > HEAD) continue;
      if (!first) t.raw(',');
      first = false;
      t.raw('[');
      const uint32_t age = since(at, k.ms);
      const uint64_t then = up > age ? up - age : 0;
      t.number(then < 9999999999999u ? then : static_cast<uint64_t>(9999999999999u));
      t.raw(k.rssi < 0 ? ",-" : ",");
      t.number(static_cast<uint32_t>(k.rssi < 0 ? -k.rssi : k.rssi));
      t.raw(",\"");
      t.hex(k.b, k.len);
      t.raw("\"]");
    }
    return t.end("]}");
  }
  void said(int part) { if ((part + 1) * PROOF_ROWS >= rows) release(); }
  void release() { if (r) r->frozen = 0; }

  Radio* r = nullptr;
  uint32_t at = 0;
  uint64_t up = 0;
  int rows = 0;
  uint16_t id = 0;
  bool burst = false;
  uint8_t list[2 * KEPT] = {};

 private:
  const Slot<Kept>& kept(int i) const { return i < KEPT ? r->kick[i] : r->beacon[i - KEPT]; }
  // Of two frames of one millisecond in one ring: does `a` belong behind `b`?
  bool later(int a, int b) const {
    return (a < KEPT) == (b < KEPT) &&
           static_cast<int16_t>(static_cast<uint16_t>(kept(a).v.nr - kept(b).v.nr)) > 0;
  }
};

// ------------------------------------------------------------------ the waves
inline uint32_t root(uint32_t n) {            // the whole part of the square root
  uint32_t r = 0;
  for (uint32_t bit = 1u << 15; bit; bit >>= 1) if ((r + bit) * (r + bit) <= n) r += bit;
  return r;
}

// The strength of each carrier divided by the mean of all, 1.0 = 80: that takes out distance,
// gain and power. iq: 52 pairs.
inline void shape_of(const int8_t* iq, uint8_t out[CARRIERS]) {
  uint32_t a[CARRIERS], sum = 0;
  for (int i = 0; i < CARRIERS; i++) {
    const int x = iq[2 * i], y = iq[2 * i + 1];
    const uint32_t square = static_cast<uint32_t>(x * x + y * y);   // at most 2^15
    a[i] = square < 32768 ? root(square << 16) : 46341;             // in 1/256
    sum += a[i];
  }
  for (int i = 0; i < CARRIERS; i++) {
    const uint32_t s = sum ? (a[i] * (CARRIERS * 80) + sum / 2) / sum : 0;
    out[i] = static_cast<uint8_t>(s < 255 ? s : 255);
  }
}

// How much the shape changed over these samples, 0 to 1000. The change of a carrier times that
// of the one four further on: the noise of two carriers is independent and cancels out, a
// moving body changes neighbours together. Of the values of the samples the lowest and the
// highest quarter are left out: single spoilt samples must not count. (motion-radio's numbers.)
constexpr int SHAPES = 48, SHAPES_LEAST = 5, APART = 4;
inline int score_of(const uint8_t* const* shape, int samples, int least = SHAPES_LEAST) {
  if (samples < least) return 0;
  if (samples > SHAPES) samples = SHAPES;
  int32_t sum[CARRIERS] = {};
  for (int s = 0; s < samples; s++) for (int i = 0; i < CARRIERS; i++) sum[i] += shape[s][i];
  int64_t value[SHAPES];                      // sorted; the sum over 44 pairs, 80 * samples = 1
  for (int s = 0; s < samples; s++) {
    int64_t v = 0;
    for (int half = 0; half < CARRIERS; half += CARRIERS / 2)
      for (int i = half; i < half + CARRIERS / 2 - APART; i++) {
        const int32_t x = shape[s][i] * samples - sum[i];
        const int32_t y = shape[s][i + APART] * samples - sum[i + APART];
        v += static_cast<int64_t>(x) * y;
      }
    int k = s;
    for (; k && value[k - 1] > v; k--) value[k] = value[k - 1];
    value[k] = v;
  }
  const int cut = samples / 4;
  int64_t total = 0;
  for (int k = cut; k < samples - cut; k++) total += value[k];
  if (total <= 0) return 0;
  // 1000 * sqrt(mean * n / (n - 1)), rounded: the root of 4 million times it, plus one, halved.
  const int64_t unit = static_cast<int64_t>(80 * 80) * samples * samples * (CARRIERS - 2 * APART);
  const int64_t big = total / (samples - 2 * cut) * (4000000 * static_cast<int64_t>(samples)) /
                      (unit * (samples - 1));
  const uint32_t twice = root(big < 4040000 ? static_cast<uint32_t>(big) : 4040000u);
  return twice < 2000 ? static_cast<int>((twice + 1) / 2) : 1000;
}
inline int score(const uint8_t (*shape)[CARRIERS], int samples) {
  const uint8_t* row[SHAPES] = {};
  for (int i = 0; i < samples && i < SHAPES; i++) row[i] = shape[i];
  return score_of(row, samples);
}

struct Moving {                               // the samples of the last second
  void restart(const Radio& r) {              // no copy on the stack: ours is small
    memset(static_cast<void*>(this), 0, sizeof(*this));
    taken = r.waves;
  }
  // Quick and often: only a few samples can wait in the radio.
  void gather(const Radio& r) {
    if (r.waves - taken > static_cast<uint32_t>(WAVES)) taken = r.waves - WAVES;
    for (; taken != r.waves; taken++) {
      Wave wave;
      if (!r.wave[taken % WAVES].copy(wave) || (any && wave.ms == ms[newest])) continue;
      newest = static_cast<uint8_t>((newest + 1) % SHAPES);
      shape_of(wave.iq, shape[newest]);
      ms[newest] = wave.ms;
      group[newest] = wave.group;
      rssi[newest] = wave.rssi;
      if (any < SHAPES) any++;
    }
  }
  // The line. Samples of different receivers or kinds of frames have different shapes: only
  // the biggest group of the last second counts.
  GUARD_ONCE int write(char* out, const uint8_t* bssid, uint32_t now, uint64_t up) {
    uint8_t in[SHAPES];
    int n = 0, best = 0;
    uint32_t winner = 0;
    for (int k = 0; k < any; k++) {           // the newest first
      const int i = (newest + SHAPES - k) % SHAPES;
      if (since(now, ms[i]) > 1000) break;
      in[n++] = static_cast<uint8_t>(i);
    }
    for (int k = 0; k < n; k++) {
      int many = 0;
      for (int j = 0; j < n; j++) many += group[in[j]] == group[in[k]];
      if (many > best) { best = many; winner = group[in[k]]; }
    }
    const uint8_t* row[SHAPES] = {};
    int8_t strength[SHAPES] = {};
    int rows = 0, fresh = 0;
    for (int k = 0; k < n; k++) {
      if (group[in[k]] != winner) continue;
      row[rows++] = shape[in[k]];
      if (now - ms[in[k]] < now - told) strength[fresh++] = rssi[in[k]];
    }
    return write_motion(out, bssid, fresh, score_of(row, rows), middle(strength, fresh), up);
  }
  void said(uint32_t now) { told = now; }

  uint32_t taken = 0, told = 0;               // samples taken over; when the last line went out
  uint32_t ms[SHAPES] = {}, group[SHAPES] = {};
  uint8_t shape[SHAPES][CARRIERS] = {};
  int8_t rssi[SHAPES] = {};
  uint8_t newest = 0, any = 0;
};

// ------------------------------------------------------------------ the waves of everybody
struct Shape {                                // one sample as it is kept
  uint32_t ms;
  uint16_t group;
  uint8_t line, gen;
  int8_t rssi;
  uint8_t pad[3];
  uint8_t v[CARRIERS];
};
static_assert(sizeof(Shape) == 64, "so many of them fit into the memory that is asked for");

// The radio stamps every frame with a clock of its own, to the microsecond. When we get the frame
// says less: it has waited for others, and our clock counts whole milliseconds. But it never comes
// too early. So of the last seconds the one with the shortest way tells how far our clock is ahead
// of the radio's, and from then on every stamp is a time of ours. (Both clocks hang on the same
// quartz, so that stays as it is, unless Wi-Fi is started anew or has slept.)
class Clock {
 public:
  // Our time in microseconds when we got a frame, and its stamp.
  void learn(uint32_t ours, uint32_t stamp) {
    const uint32_t ahead = ours - stamp;
    const int32_t more = static_cast<int32_t>(ahead - least);
    if (!known || more < 0 || more > static_cast<int32_t>(ANOTHER_US)) {
      least = lately = ahead;
      from = ours;
      known = true;
      return;
    }
    if (static_cast<int32_t>(ahead - lately) < 0) lately = ahead;
    if (static_cast<int32_t>(ours - from) < static_cast<int32_t>(LATELY_US)) return;
    if (lately - least > SLIPPED_US) least = lately;          // it has lost time
    lately = ahead;
    from = ours;
  }
  uint32_t ours(uint32_t stamp) const { return stamp + least; }

 private:
  static constexpr uint32_t ANOTHER_US = 1000000, LATELY_US = 2000000, SLIPPED_US = 2000;
  uint32_t least, lately, from;               // lately: the shortest way since `from`
  bool known;
};

// The samples of the last second, or of more, and the three lines about them. A number is the place
// in the tables, so it can get another owner. Two rules keep that apart: a number is used in a line
// only after guard_who has told whose it is, and only samples of just that owner count for it.
//
// Each sample is kept twice: as its shape, for the scores, and as the chip gave it, for the Pi.
// Of the latter only so many wait as the faster line can carry in the time for which they are worth
// something; each one goes out once, or never.
class Everybody {
 public:
  static constexpr uint32_t LINES_MS = 250, SILENT_MS = 1000, WHO_MS = 10000, RAW_MS = 100,
      RAW_LATE_MS = 500;
  static constexpr int LEAST = 3;             // samples for a score; the Pi wants as many
  static constexpr int RAW_ROWS = 2, ROWS = 40;               // in one line
  static constexpr uint32_t OTHERS = 4;       // of so many raw rows one is not of a beam
  int8_t loudest;                             // a nameless receipt that is stronger is not wanted:
                                              // the Pi stands beside us, its own ones are many

  void begin(Crowd* c, Shape* for_shapes, int shapes, Sample* for_raws, int raws, uint32_t now) {
    memset(static_cast<void*>(this), 0, sizeof(*this));
    from = c;
    shape = for_shapes;
    room = static_cast<uint32_t>(shapes);
    raw = for_raws;
    raw_room = raws;
    loudest = INT8_MAX;
    drop_raws();
    lines_ms = now;
    how_ms = who_ms = now - WHO_MS;
  }
  // `guard beam`: more samples of these lines, for a while.
  void aim(const uint8_t* line, int many, uint32_t now) {
    from->aim(line, many);
    beams = many;
    beam_ms = now;
  }
  // Often: only some thirty samples can wait. `now` in ticks and `up`, the time since the start,
  // are the same moment. `raws`: the line is the faster one, so they are wanted.
  void gather(uint32_t now, uint64_t up, bool raws) {
    if (beams && now - beam_ms >= BEAM_MS) aim(nullptr, 0, now);
    if (!raws) drop_raws();
    const uint32_t there = from->samples, ticks_to_up = static_cast<uint32_t>(up) - now;
    if (there - taken >= static_cast<uint32_t>(READY)) taken = there - READY + 1;
    for (; taken != there; taken++) {
      Sample got;
      if (!from->ready[taken % READY].copy(got)) continue;
      if (nameless(got) && got.rssi > loudest) continue;
      clock.learn((got.ms + ticks_to_up) * 1000, got.us);
      gains |= got.agc | got.fft;
      if (raws) keep(got, now);
      if (nameless(got)) continue;            // nobody's score
      if (got.rate & MORE) continue;          // the scores are the same with and without a beam
      Shape& s = shape[count % room];
      shape_of(got.iq, s.v);
      s.ms = got.ms;
      s.group = got.group;
      s.line = got.line;
      s.gen = got.gen;
      s.rssi = got.rssi;
      count++;
    }
  }

  // ---- who has which number ----
  bool who_due(const Radio& r, uint32_t now) {
    if (more_who || now - how_ms >= WHO_MS) return true;
    if (now - who_ms < LINES_MS) return false;
    who_ms = now;
    for (int i = 0; i < LINES; i++) if (due(r, i, now)) return true;
    return false;
  }
  GUARD_ONCE int write_who(char* out, const Radio& r, uint32_t now) {
    Text t(out);
    t.raw("{\"t\":\"guard_who\"");
    how = now - how_ms >= WHO_MS;
    if (how) {                                // see Crowd::Tally; at the end the time stamps
      const Crowd::Tally& c = from->tally;
      const uint32_t all[] = {c.waves, c.broken, c.met, c.receipts, c.answers, c.bonds, c.named};
      t.raw(",\"how\":[");
      for (uint32_t n : all) { t.number(n); t.raw(','); }
      t.value(r.stamps);
      t.raw(']');
    }
    t.raw(",\"l\":[");
    rows = 0;
    more_who = false;
    for (int k = 0; k < LINES; k++) {
      const int i = (who_first + k) % LINES;
      if (!due(r, i, now)) continue;
      const int before = t.length();
      if (rows) t.raw(',');
      if (rows == ROWS || !who_row(t, r, i, saying[rows]) || t.longer(0, LINE_LONGEST - 3)) {
        t.back(before);
        more_who = true;
        who_next = static_cast<uint8_t>(i);
        break;
      }
      in[rows++] = static_cast<uint8_t>(i);
    }
    return t.end("]}");
  }

  // ---- how much their waves changed ----
  bool lines_due(uint32_t now) const {
    return now - lines_ms >= (count != lines_count ? LINES_MS : SILENT_MS);
  }
  GUARD_ONCE int write_lines(char* out, uint32_t now, uint64_t up) {
    memset(fresh, 0, sizeof(fresh));
    for (uint32_t k = count; k != oldest(); k--) {
      const Shape& s = at(k - 1);
      if (since(now, s.ms) > 1000) break;
      if (counts(s) && earlier(counted[s.line], k)) fresh[s.line] = 1;
    }
    Text t(out);
    t.raw("{\"t\":\"guard_lines\"");
    t.time("up", up);
    t.raw(",\"l\":[");
    rows = 0;
    until = count;
    for (int k = 0; k < LINES && rows < ROWS; k++) {
      const int i = (lines_first + k) % LINES;
      if (!fresh[i]) continue;
      const int before = t.length();
      if (rows) t.raw(',');
      line_row(t, i, now);
      if (t.longer(0, LINE_LONGEST - 3)) { t.back(before); break; }
      in[rows++] = static_cast<uint8_t>(i);
    }
    return t.end("]}");
  }

  // ---- the waves themselves ----
  // Worth a line: enough for a full one, or somebody has waited for a while.
  bool raw_due(uint32_t now) {
    int waiting = 0;
    for (int i = 0; i < raw_room; i++) {
      if (!worth(raw[i], now) || !may_go(raw[i], now)) continue;
      if (++waiting == RAW_ROWS || since(now, raw[i].ms) >= RAW_MS) return true;
    }
    return false;
  }
  // The rows go out as the chip gave them. Their times are reckoned back from `up`.
  GUARD_ONCE int write_raw(char* out, uint32_t now, uint64_t up) {
    const uint32_t up_us = static_cast<uint32_t>(up) * 1000;
    Text t(out);
    t.raw("{\"t\":\"guard_raw\"");
    t.time("up", up);
    t.raw(",\"w\":[");
    for (rows = 0; rows < RAW_ROWS; rows++) {
      const int i = next_raw(now);
      if (i < 0) break;
      in[rows] = static_cast<uint8_t>(i);
      const Sample& s = raw[i];
      turn[bucket(s)] = ++turns;
      const int32_t us = static_cast<int32_t>(up_us - clock.ours(s.us));
      t.raw(rows ? ",[" : "[");
      t.number(us < 0 ? 0 : us < 999900 ? static_cast<uint32_t>(us + 50) / 100 : 9999);
      t.raw(',');
      t.value(nameless(s) ? -1 - s.line : s.line);
      t.raw(",\"");
      t.raw("trdn"[s.group & 3]);
      t.raw("\",");
      t.value(s.rssi);
      t.raw(',');
      if (gains) { t.value(s.agc); t.raw(','); t.value(s.fft); } else t.raw("null,null");
      t.raw(',');
      const int rate = s.rate & ~MORE;
      if (rate < ALL_SPEEDS) t.value(rate); else t.raw("null");
      t.raw(",\"");
      t.base64(reinterpret_cast<const uint8_t*>(s.iq), sizeof(s.iq));
      t.raw("\"]");
    }
    return t.end("]}");
  }

  // Only what went out counts as told.
  void who_said(uint32_t now) {
    if (how) how_ms = now;
    for (int k = 0; k < rows; k++) {
      told[in[k]] = saying[k];
      told[in[k]].ms = now;
    }
    if (more_who) who_first = who_next;
  }
  void lines_said(uint32_t now) {
    lines_ms = now;
    lines_count = until;
    for (int k = 0; k < rows; k++) counted[in[k]] = until;
    if (rows) lines_first = static_cast<uint8_t>((in[rows - 1] + 1) % LINES);
  }
  void lines_failed(uint32_t now) { lines_ms = now; }
  void raw_said() { for (int k = 0; k < rows; k++) drop(raw[in[k]]); }

 private:
  struct Told { uint32_t what, ms; uint8_t gen; };            // what: 0, never told
  struct Who { uint8_t mac[6]; uint8_t point, gen; bool own; };

  // Shapes are numbered as they came; the number behind the newest one is `count`.
  uint32_t oldest() const { return count > room ? count - room : 0; }
  const Shape& at(uint32_t number) const { return shape[number % room]; }
  static bool earlier(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }
  template <class T> bool counts(const T& s) const {          // of a Shape, or of a Sample
    return told[s.line].what && told[s.line].gen == s.gen;
  }

  // ---- the raw samples that wait ----
  // They lie in any order. An empty place has the line NOBODY. The nameless ones wait together, but
  // they take turns as if each access point had one more line for them.
  static bool nameless(const Sample& s) { return (s.group & 3) == NAMELESS; }
  static int bucket(const Sample& s) { return s.line + (nameless(s) ? LINES : 0); }
  static int queue(const Sample& s) { return nameless(s) ? LINES : s.line; }
  bool may_go(const Sample& s, uint32_t now) {                // not more than so many in a second
    if (now - part_ms >= PART_MS) { part_ms = now; part = 0; }
    return !nameless(s) || part < PART;
  }
  void drop(Sample& s) {
    if (s.line == NOBODY) return;
    waits[queue(s)]--;
    s.line = NOBODY;
  }
  void drop_raws() {
    for (int i = 0; i < raw_room; i++) raw[i].line = NOBODY;
    memset(waits, 0, sizeof(waits));
  }
  bool worth(Sample& s, uint32_t now) {       // else its place is free
    if (s.line == NOBODY) return false;
    if (since(now, s.ms) <= RAW_LATE_MS && counts(s)) return true;
    drop(s);
    return false;
  }
  // When there is no place left, the line of which most are waiting gives up its oldest one; a line
  // with a beam may have four times as many, and so may all nameless ones together. So nobody can
  // push out the few of a quiet device.
  void keep(const Sample& got, uint32_t now) {
    if (!counts(got)) return;
    constexpr int EMPTY = 1024;
    int at = -1, most = 0;
    for (int i = 0; i < raw_room && most < EMPTY; i++) {
      const bool there = worth(raw[i], now);
      const bool more = there && (nameless(raw[i]) || from->beam[raw[i].line]);
      const int many = !there ? EMPTY : waits[queue(raw[i])] * (more ? 1 : 4);
      if (many > most || (many == most && earlier(raw[i].ms, raw[at].ms))) { most = many; at = i; }
    }
    if (at < 0) return;
    drop(raw[at]);
    raw[at] = got;
    waits[queue(got)]++;
  }
  // The one that goes out next, -1: none. A nameless one and one with a name in turn, as long as
  // there are both. Of those with a name first the beams, but one of four is of somebody else, so
  // that three beams cannot make all others silent. Among these the line that has waited longest,
  // and of that line its oldest.
  int next_raw(uint32_t now) {
    int best = -1, first = 0;
    for (int i = 0; i < raw_room; i++) {
      const Sample& s = raw[i];
      if (!worth(raw[i], now) || !may_go(s, now) || (rows && i == in[0])) continue;
      const int rank = (nameless(s) != was_nameless ? 2 : 0) +
                       (!nameless(s) && !from->beam[s.line] == !(raw_turn % OTHERS) ? 1 : 0);
      if (best >= 0) {
        const Sample& b = raw[best];
        if (rank != first ? rank < first
            : bucket(b) != bucket(s) ? !earlier(turn[bucket(s)], turn[bucket(b)])
            : !earlier(s.us, b.us)) continue;
      }
      best = i;
      first = rank;
    }
    if (best < 0) return best;
    was_nameless = nameless(raw[best]);
    if (was_nameless) part++; else raw_turn++;
    return best;
  }
  // Who has this number now? 0: nobody, else something that changes with whatever is told of him.
  GUARD_ONCE static uint32_t who_is(const Radio& r, int line, Who& w) {
    w = {};
    w.point = NOBODY;
    if (line < POINTS) {
      Point p;
      if (!r.pkey[line] || !r.ap[line].copy(p)) return 0;
      memcpy(w.mac, p.head + 10, 6);
      w.gen = p.gen;
      w.point = static_cast<uint8_t>(line);
      w.own = r.mine(w.mac);
    } else {
      Station s;
      const int i = line - POINTS;
      if (!r.skey[i] || !r.st[i].copy(s) || r.point_of(s.mac) >= 0) return 0;
      memcpy(w.mac, s.mac, 6);
      w.gen = s.gen;
      w.own = s.flags & OWN;
      const int point = s.flags & BONDED ? r.point_of(s.bssid) : -1;
      if (point >= 0 && point < POINTS) w.point = static_cast<uint8_t>(point);
    }
    return (r.key(w.mac) * 2654435761u ^ static_cast<uint32_t>(w.point << 1 | w.own)) | 1u << 31;
  }
  bool due(const Radio& r, int line, uint32_t now) {
    Who w;
    Told& o = told[line];
    const uint32_t what = who_is(r, line, w);
    if (what && what == o.what && now - o.ms < WHO_MS) { o.gen = w.gen; return false; }
    if (!what) o.what = 0;
    return what != 0;
  }
  static bool who_row(Text& t, const Radio& r, int line, Told& as) {
    Who w;
    as.what = who_is(r, line, w);
    as.gen = w.gen;                           // whoever is there now, perhaps not a moment later
    if (!as.what) return false;
    t.raw('[');
    t.value(line);
    t.raw(",\"");
    if (w.own || line < POINTS) t.address(w.mac);             // of strangers only a number
    t.raw("\",");
    if (w.point == NOBODY) t.raw("null"); else t.value(w.point);
    t.raw(w.own ? ",1]" : ",0]");
    return true;
  }
  // Samples that were sent in another way have another shape, so only one group counts: the
  // receipts when there are enough of them, because they are always sent alike; else the biggest
  // one.
  GUARD_ONCE void line_row(Text& t, int line, uint32_t now) {
    int n = 0, receipts = 0, best = 0;
    uint16_t group = 0;
    for (uint32_t k = count; k != oldest() && n < SHAPES; k--) {
      const Shape& s = at(k - 1);
      if (since(now, s.ms) > 1000) break;
      if (s.line != line || !counts(s)) continue;
      mine[n++] = k;
      if ((s.group & 3) != BY_NAME) { receipts++; group = s.group; }
    }
    for (int k = 0; k < n && receipts < LEAST; k++) {
      int many = 0;
      for (int j = 0; j < n; j++) many += at(mine[j] - 1).group == at(mine[k] - 1).group;
      if (many > best) { best = many; group = at(mine[k] - 1).group; }
    }
    int all = 0, fresh_ones = 0;
    for (int k = 0; k < n; k++) {
      const Shape& s = at(mine[k] - 1);
      if (s.group != group) continue;
      row[all++] = s.v;
      if (earlier(counted[line], mine[k])) strength[fresh_ones++] = s.rssi;
    }
    t.raw('[');
    t.value(line);
    t.raw(',');
    t.value(score_of(row, all, LEAST));
    t.raw(',');
    t.value(fresh_ones);
    t.raw(',');
    if (fresh_ones) t.value(middle(strength, fresh_ones)); else t.raw("null");
    t.raw(']');
  }

  Crowd* from;
  Shape* shape;
  uint32_t room, taken, count;                // taken: of the Wi-Fi task's samples
  uint32_t how_ms, who_ms, lines_ms, lines_count, until;
  Told told[LINES];
  uint32_t counted[LINES];                    // told up to which number
  Sample* raw;
  int raw_room, beams;
  uint32_t beam_ms, raw_turn;
  uint32_t turn[LINES + POINTS], turns;       // when a raw sample of this line was last told
  uint32_t part_ms;                           // `part` nameless ones were chosen since then
  uint8_t part;
  bool was_nameless;                          // the last one that went out
  uint8_t waits[LINES + 1];                   // how many of it are waiting
  uint8_t gains;                              // not 0: the chip does say its gains
  Clock clock;
  Told saying[ROWS];                          // what the line of guard_who tells that goes out now
  uint32_t mine[SHAPES];                      // for line_row(): our task has little stack
  const uint8_t* row[SHAPES];
  int8_t strength[SHAPES];
  uint8_t fresh[LINES], in[ROWS];
  int rows;
  uint8_t who_first, who_next, lines_first;
  bool more_who, how;
};

// ------------------------------------------------------------------ what is said next
enum class Say : uint8_t { NOTHING, TRACK, MOTION, COUNT, STATUS, BEACONS, PROOF, ROSTER, LIVE, WHO,
                           LINES, RAW };

// The order while the addition is on: track, movement, the lines of everybody, counts, status,
// beacons, proof, roster, the live line, and last the raw waves, which only the faster cable gets.
// The answers to commands come before all of them. The long series are many lines in a row (a
// roster in a full lecture hall takes nine seconds), so a live line that has waited for half a
// second may go between two of theirs: that is 5 % of what may be said.
class Talk {
 public:
  static constexpr uint32_t COUNT_MS = 5000, BEACONS_MS = 10000, ROSTER_MS = 30000,
      FIRST_ROSTER_MS = 5000, TRACK_MS = 200, TRACK_SILENT_MS = 1000, MOTION_MS = 250,
      BURST_WAIT_MS = 2000, BURST_PAUSE_MS = 60000, LIVE_MS = 100, LIVE_LATE_MS = 500,
      QUICK_MS = 20000;

  void begin(Radio& r, uint32_t now) {        // `guard on`: the tables are empty
    const uint16_t id = proofs.id;
    memset(static_cast<void*>(this), 0, sizeof(*this));
    proofs.id = id;
    proofs.r = &r;
    tick = now;
    beacons_ms = now;
    roster_ms = now;
    roster_wait = FIRST_ROSTER_MS;
    burst_ms = now - BURST_PAUSE_MS;
    kinds = 7;
    temp = NO_TEMP;
    beacons.restart(r, now);
  }
  // Every turn: do we hear, on which channel, which kinds of frames come completely?
  void listen(Radio& r, uint32_t now, bool hearing, uint8_t channel, uint32_t complete_now) {
    const uint32_t passed = now - tick;
    tick = now;
    if (hearing) {
      heard_ms += passed;
    } else {
      if (!deaf) {                            // noticed late: the silence counts as deafness too
        const uint32_t silent = since(now, r.at_ms), told = heard_ms - count_heard;
        const uint32_t less = silent < told ? silent : told;
        heard_ms -= less;
        beacons.deaf += less;
      }
      beacons.deaf += passed;
    }
    deaf = !hearing;
    if (live && now - quick_ms >= QUICK_MS) live = false;
    if (live && deaf) live_from(r, now);      // while deaf nothing is said, and not 0 either
    kinds &= complete_now;
    if (hearing && channel && channel != ch) {
      if (ch) {                               // another channel: every window begins anew
        counted(r);
        beacon_series.close();
        beacons.restart(r, now);
        beacons_ms = now;
        kinds = complete_now;
      }
      ch = channel;
    }
    if (r.bursts != bursts) {
      bursts = r.bursts;
      if (!burst && now - burst_ms >= BURST_PAUSE_MS) { burst = true; burst_ms = now; }
    }
  }
  void follow(Radio& r, uint32_t now) { track_n = r.follow.n; track_ms = now; }
  void waves(Radio& r, uint32_t now) { moving.restart(r); moving.told = motion_ms = now; }
  void quick(Radio& r, uint32_t now) {        // `guard quick`; said again it goes on
    if (!live) live_from(r, now);
    live = true;
    quick_ms = now;
  }
  // How long our task may sleep when there is nothing to say: until the next live line is due.
  uint32_t rest(uint32_t now, uint32_t longest) const {
    const uint32_t age = now - live_try;
    return !live ? longest : age >= LIVE_MS ? 1 : LIVE_MS - age < longest ? LIVE_MS - age : longest;
  }
  void prove(Radio& r, uint32_t now, uint64_t up) {           // `guard proof`
    proof_series.begin(proofs.plan(r, now, up));
    answer = true;
  }
  bool answering() const { return answer && proof_series.open(); }
  void end() { proof_series.close(); proofs.release(); }

  // On the faster line the lines about everybody's waves are extra ones (see Pace): what is due of
  // them while the usual ones have to wait.
  Say extra(const Radio& r, uint32_t now) {
    if (!all || !quick_line) return Say::NOTHING;
    return all->lines_due(now) ? Say::LINES : all->who_due(r, now) ? Say::WHO
         : raw_due(now) ? Say::RAW : Say::NOTHING;
  }
  bool is_extra() const {
    return quick_line && (what == Say::LINES || what == Say::WHO || what == Say::RAW);
  }

  // The next line that is due: its length, and `what` it is. STATUS is written by the caller.
  // `only`: there is no room for a usual one now, but for this one.
  int next(Radio& r, uint32_t now, uint64_t up, bool status_due, char* out,
           Say only = Say::NOTHING) {
    what = only != Say::NOTHING ? only : pick(r, now, up, status_due);
    if (what == Say::NOTHING && raw_due(now)) what = Say::RAW;
    switch (what) {
      case Say::WHO: return all->write_who(out, r, now);
      case Say::LINES: return all->write_lines(out, now, up);
      case Say::RAW: return all->write_raw(out, now, up);
      case Say::TRACK: {
        const uint32_t n = r.follow.n;
        fence();
        track_told = n;
        const uint32_t fresh = n - track_n;
        int8_t v[sizeof(r.follow.v)];
        int values = 0;
        for (uint32_t k = 0; k < fresh && k < sizeof(v); k++)
          v[values++] = r.follow.v[(n - 1 - k) % sizeof(v)];
        return write_track(out, r.follow.mac, now - track_ms, static_cast<int>(fresh), v, values,
                           up);
      }
      case Say::MOTION: return moving.write(out, r.wave_from, now, up);
      case Say::COUNT:
        count_now = r.counts();
        return write_count(out, count_now, count_before, heard_ms - count_heard, ch, up, kinds,
                           temp);
      case Say::BEACONS: return beacons.write(out, beacon_series.part);
      case Say::PROOF: return proofs.write(out, proof_series.part);
      case Say::ROSTER: return rosters.write(out, roster_series.part);
      case Say::LIVE:
        live_now = heard_by(r.c);
        return write_live(out, live_now, live_before, now - live_ms, up);
      case Say::NOTHING: case Say::STATUS: break;
    }
    return 0;
  }
  // The line of the last next() went out; `then` was the time given to next().
  void went(Radio& r, uint32_t then, uint32_t complete_now) {
    switch (what) {
      case Say::TRACK: track_n = track_told; track_ms = then; break;
      case Say::MOTION: moving.said(then); motion_ms = then; break;
      case Say::COUNT:
        count_before = count_now;
        count_heard = heard_ms;
        kinds = complete_now;
        if (r.c.nav_max == count_now.nav_max) r.nav_turn = r.nav_turn + 1;
        break;
      case Say::BEACONS: beacons.said(beacon_series.part); beacon_series.part++; break;
      case Say::PROOF: proofs.said(proof_series.part); proof_series.part++; answer = false; break;
      case Say::ROSTER: rosters.said(roster_series.part); roster_series.part++; break;
      case Say::LIVE: live_before = live_now; live_ms = live_try = then; break;
      case Say::WHO: all->who_said(then); break;
      case Say::LINES: all->lines_said(then); break;
      case Say::RAW: all->raw_said(); break;
      case Say::NOTHING: case Say::STATUS: break;
    }
  }
  // It did not. Nothing of it counts as told. Quick lines are due again at once, of a series
  // the next part comes; beacons are only good as a whole round.
  void failed(Radio&, uint32_t then) {
    switch (what) {
      case Say::MOTION: motion_ms = then; break;
      case Say::BEACONS: beacon_series.close(); break;
      case Say::PROOF:
        proof_series.part++;
        if (!proof_series.open()) { proofs.release(); answer = false; }
        break;
      case Say::ROSTER: roster_series.part++; break;
      case Say::LIVE: live_try = then; break;                 // left out: the next one tells it
      case Say::LINES: all->lines_failed(then); break;
      default: break;
    }
  }
  // Those of which the next one tells what this one would have said, and pictures: nobody waits
  // long for them, and nothing is lost when they stay away.
  static bool may_be_left_out(Say s) {
    return s == Say::LIVE || s == Say::WHO || s == Say::LINES || s == Say::RAW;
  }
  static uint32_t patience(Say s) {
    if (s == Say::RAW) return 0;              // not in between, when the old program begins again;
                                              // and the places of its rows must stay as they are
    return s == Say::TRACK || s == Say::MOTION || may_be_left_out(s) ? QUICK_PATIENCE_MS
                                                                     : PATIENCE_MS;
  }

  Rosters rosters;
  Beaconing beacons;
  Proofs proofs;
  Moving moving;
  Everybody* all;                             // while everybody's waves are asked for
  bool quick_line;                            // the faster one, set before every turn
  bool calm;                                  // the old program is silent, set before every turn
  Say what;
  int temp;                                   // of the chip, set before every turn

 private:
  bool raw_due(uint32_t now) { return all && quick_line && calm && all->raw_due(now); }
  Say pick(Radio& r, uint32_t now, uint64_t up, bool status_due) {
    if (answering()) return Say::PROOF;
    if (r.follow.on) {
      const uint32_t age = now - track_ms;
      if (age >= TRACK_SILENT_MS || (age >= TRACK_MS && r.follow.n != track_n)) return Say::TRACK;
    }
    if (r.wave_on && now - motion_ms >= MOTION_MS) return Say::MOTION;
    if (all && all->lines_due(now)) return Say::LINES;
    if (all && all->who_due(r, now)) return Say::WHO;
    if (!deaf && heard_ms - count_heard >= COUNT_MS) return Say::COUNT;
    if (status_due) return Say::STATUS;
    const uint32_t waits = live && !deaf ? now - live_try : 0;
    if (waits >= LIVE_LATE_MS) return Say::LIVE;
    if (!deaf && !beacon_series.open() && now - beacons_ms >= BEACONS_MS) {
      beacons_ms = now;
      beacon_series.begin(beacons.plan(r, now, up));
    }
    if (beacon_series.open()) return Say::BEACONS;
    if (burst && !proof_series.open() && now - burst_ms >= BURST_WAIT_MS) {
      burst = false;
      burst_ms = now;
      proof_series.begin(proofs.plan(r, now, up, true));
    }
    if (proof_series.open()) return Say::PROOF;
    if (!roster_series.open() && now - roster_ms >= roster_wait) {
      roster_ms = now;
      roster_wait = ROSTER_MS;
      roster_series.begin(rosters.plan(r, now, up));
    }
    return roster_series.open() ? Say::ROSTER : waits >= LIVE_MS ? Say::LIVE : Say::NOTHING;
  }
  void live_from(const Radio& r, uint32_t now) {
    live_before = heard_by(r.c);
    live_ms = live_try = now;
  }
  void counted(Radio& r) {                    // forget what was counted since the last line
    count_before = r.counts();
    count_heard = heard_ms;
    r.nav_turn = r.nav_turn + 1;
  }

  Series beacon_series, proof_series, roster_series;
  Counts count_before, count_now;
  uint32_t tick, heard_ms, count_heard;       // heard_ms: time in which we really listened
  uint32_t beacons_ms, roster_ms, roster_wait, track_ms, track_n, track_told, motion_ms;
  uint32_t burst_ms, bursts, kinds;
  Heard live_before, live_now;
  uint32_t quick_ms, live_ms, live_try;       // last command; last line; last try of one
  uint8_t ch;
  bool deaf, burst, answer, live;
};

}  // namespace
}  // namespace guard
