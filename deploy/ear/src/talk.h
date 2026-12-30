// Sentinel — © 2026 Abdullah Samir. All rights reserved.
//
// An extra ear of the radar and the box: the language that they speak, the board's side of it.
// The box's side is core/radio/outpost.py, and that file explains it. Both are tested with the same
// examples (tests/fixtures/radio/ear/packets.json): every good packet is read here and built
// again byte for byte, every bad one refused.
//
// Pure logic: no chip, no memory of its own, no clock. The same file is compiled for the chip and
// on the Pi. Whatever comes over the network is hostile, so every length is looked at before a byte is
// read. Also in a signed packet: the box can have a fault, too.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <initializer_list>

namespace ear {

constexpr uint16_t PORT = 5599;               // of both sides (UDP), if the settings say no other
constexpr uint8_t LANGUAGE = 1;
constexpr int HEAD_BYTES = 20, TAG_BYTES = 16, KEY_BYTES = 32;
constexpr int PACKET_MAX = 1400;              // never cut in two on the way
constexpr int BODY_MAX = PACKET_MAX - HEAD_BYTES - TAG_BYTES;
constexpr int IQ_BYTES = 104;                 // 52 carriers from -26 to 26: imaginary, real part

enum Kind : uint8_t {
  HELLO = 'h', STATE = 's', WAVES = 'w', GIVE = 'g',                       // from the ear
  WELCOME = 'W', WHO = 'Q', LIST = 'L', RATE = 'R', UPDATE = 'U', PIECE = 'P', FORGET = 'F'
};
enum Way : uint8_t { FROM_EAR = 'e', FROM_BOX = 'b' };
// Why an ear began. The numbers are places in REASONS of outpost.py.
enum Reason : uint8_t { POWER, NEW_PROGRAM, FELL, HUNG, ALONE, OTHER, REASONS };
// How a wave was recognised (HOWS there): the same numbers as guard_radio.h has.
enum How : uint8_t { NAMED, OF_POINT, OF_DEVICE, OF_NOBODY, HOWS };
enum : uint8_t { POINT = 1, DEVICE = 2 };     // kinds in the list: an own access point, a device
enum : uint8_t { ON_TRIAL = 128 };            // in State::slot
constexpr uint8_t BUSY_UNKNOWN = 255;
constexpr int8_t WARMTH_UNKNOWN = -128;

constexpr int STATE_BYTES = 48, WAVES_HEAD = 23, WAVE_BYTES = 11 + IQ_BYTES;
constexpr int LIST_HEAD = 7, ENTRY_BYTES = 9, RATE_HEAD = 5, UPDATE_BYTES = 40, GIVE_BYTES = 5;
constexpr int PIECE_HEAD = 4;
constexpr int WAVES_MAX = (BODY_MAX - WAVES_HEAD) / WAVE_BYTES;            // in one packet: 11
constexpr int ENTRIES_MAX = (BODY_MAX - LIST_HEAD) / ENTRY_BYTES;          // 150
constexpr int PIECE_BYTES = 1024, GIVE_MAX = 8, BEAMS_MAX = 3;

struct Head { uint8_t kind; uint32_t ear, its, ours, count; };

struct State {
  uint16_t program;
  uint8_t reason, slot;
  uint8_t mac[6], point[6];
  uint8_t channel;
  int8_t rssi;
  uint32_t up;
  uint16_t starts;
  uint32_t heard, measured, sent, lost;
  uint16_t free;
  uint32_t list;
  uint8_t busy;
  int8_t warm;
};
struct Wave {
  uint32_t at;
  uint16_t number;
  uint8_t how;
  int8_t rssi;
  uint8_t agc;
  int8_t fft;
  uint8_t rate;
  int8_t iq[IQ_BYTES];
};
struct Waves {                                // what stands before the waves of a packet
  uint32_t list;
  uint64_t router;
  uint32_t router_at, made;
  uint16_t lost;
};
struct Entry { uint16_t number; uint8_t kind; uint8_t mac[6]; };
struct Part { uint32_t version; uint8_t part, parts, many; };                // of a list
struct Rate { bool on; uint16_t most; uint8_t step, many; uint16_t beams[BEAMS_MAX]; };
struct Update { uint16_t program; uint32_t size; uint16_t piece; uint8_t sha256[32]; };
struct Give { uint16_t program, first; uint8_t many; };
struct Piece { uint16_t program, index; const uint8_t* data; int bytes; };

// ------------------------------------------------------------------ bytes, little-endian
class Out {                                   // whoever writes knows that there is room
 public:
  explicit Out(uint8_t* to) : at(to), start(to) {}
  void u8(uint32_t v) { *at++ = static_cast<uint8_t>(v); }
  void u16(uint32_t v) { u8(v); u8(v >> 8); }
  void u32(uint32_t v) { u16(v); u16(v >> 16); }
  void u64(uint64_t v) { u32(static_cast<uint32_t>(v)); u32(static_cast<uint32_t>(v >> 32)); }
  void bytes(const void* from, size_t n) { memcpy(at, from, n); at += n; }
  int length() const { return static_cast<int>(at - start); }

 private:
  uint8_t *at, *const start;
};
class In {                                    // reads zeros behind the end, and says so at the end
 public:
  In(const uint8_t* from, int n) : at(from), left(n) {}
  uint8_t u8() { return take(1) ? at[-1] : 0; }
  uint16_t u16() { return take(2) ? static_cast<uint16_t>(at[-2] | at[-1] << 8) : 0; }
  uint32_t u32() { const uint32_t low = u16(); return low | static_cast<uint32_t>(u16()) << 16; }
  uint64_t u64() { const uint64_t low = u32(); return low | static_cast<uint64_t>(u32()) << 32; }
  void bytes(void* to, int n) { if (take(n)) memcpy(to, at - n, static_cast<size_t>(n)); }
  const uint8_t* rest() const { return at; }
  int more() const { return left; }
  bool all() const { return left == 0; }      // neither too short nor too long

 private:
  bool take(int n) {
    if (left < n) { left = -1; return false; }
    left -= n;
    at += n;
    return true;
  }
  const uint8_t* at;
  int left;
};

// ------------------------------------------------------------------ SHA-256 and the signature
// Of our own, so that the Pi tests the very code that the chip runs. A full packet costs the chip
// about a third of a millisecond, and there are some twenty in a second.
class Sha256 {
 public:
  Sha256() { begin(); }
  void begin() {
    static constexpr uint32_t FIRST[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(state, FIRST, sizeof(state));
    total = 0;
  }
  void add(const void* data, size_t n) {
    const uint8_t* from = static_cast<const uint8_t*>(data);
    size_t have = total & 63;
    total += n;
    while (n) {
      if (!have && n >= 64) { block(from); from += 64; n -= 64; continue; }
      const size_t now = n < 64 - have ? n : 64 - have;
      memcpy(waits + have, from, now);
      from += now;
      n -= now;
      if ((have += now) == 64) { block(waits); have = 0; }
    }
  }
  void end(uint8_t out[32]) {
    const uint64_t bits = total * 8;
    const uint8_t one = 0x80, zero = 0;
    add(&one, 1);
    while ((total & 63) != 56) add(&zero, 1);
    uint8_t length[8];
    for (int i = 0; i < 8; i++) length[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    add(length, 8);
    for (int i = 0; i < 32; i++) out[i] = static_cast<uint8_t>(state[i / 4] >> (24 - 8 * (i % 4)));
  }

 private:
  static uint32_t turn(uint32_t x, int n) { return x >> n | x << (32 - n); }
  void block(const uint8_t* p) {
    static constexpr uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2};
    uint32_t w[16], s[8];
    for (int i = 0; i < 16; i++)
      w[i] = static_cast<uint32_t>(p[4 * i]) << 24 | static_cast<uint32_t>(p[4 * i + 1]) << 16 |
             static_cast<uint32_t>(p[4 * i + 2]) << 8 | p[4 * i + 3];
    memcpy(s, state, sizeof(s));
    for (int i = 0; i < 64; i++) {
      if (i >= 16) {
        const uint32_t a = w[(i + 1) & 15], b = w[(i + 14) & 15];
        w[i & 15] += w[(i + 9) & 15] + (turn(a, 7) ^ turn(a, 18) ^ a >> 3) +
                     (turn(b, 17) ^ turn(b, 19) ^ b >> 10);
      }
      const uint32_t t = s[7] + (turn(s[4], 6) ^ turn(s[4], 11) ^ turn(s[4], 25)) +
                         ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i & 15];
      const uint32_t u = (turn(s[0], 2) ^ turn(s[0], 13) ^ turn(s[0], 22)) +
                         ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
      memmove(s + 1, s, 28);
      s[4] += t;
      s[0] = t + u;
    }
    for (int i = 0; i < 8; i++) state[i] += s[i];
  }
  uint32_t state[8];
  uint64_t total;
  uint8_t waits[64];
};

inline void sign(const uint8_t key[KEY_BYTES], Way way, const uint8_t* packet, int n,
                 uint8_t tag[TAG_BYTES]) {    // the first half of HMAC-SHA256
  uint8_t pad[64] = {}, sum[32];
  memcpy(pad, key, KEY_BYTES);
  for (uint8_t& b : pad) b ^= 0x36;
  Sha256 h;
  h.add(pad, sizeof(pad));
  h.add(&way, 1);
  h.add(packet, static_cast<size_t>(n));
  h.end(sum);
  for (uint8_t& b : pad) b ^= 0x36 ^ 0x5c;
  h.begin();
  h.add(pad, sizeof(pad));
  h.add(sum, sizeof(sum));
  h.end(sum);
  memcpy(tag, sum, TAG_BYTES);
}

inline uint32_t ear_id(const uint8_t key[KEY_BYTES]) {
  uint8_t sum[32];
  Sha256 h;
  h.add("sentinel ear", 12);
  h.add(key, KEY_BYTES);
  h.end(sum);
  return In(sum, 4).u32();
}

// ------------------------------------------------------------------ whole packets
// The body stands behind the place for the head already. Returns the length of the packet.
inline int seal(uint8_t* packet, const uint8_t key[KEY_BYTES], Way way, const Head& h, int body) {
  Out o(packet);
  o.bytes("SE", 2);
  o.u8(LANGUAGE);
  o.u8(h.kind);
  o.u32(h.ear);
  o.u32(h.its);
  o.u32(h.ours);
  o.u32(h.count);
  sign(key, way, packet, HEAD_BYTES + body, packet + HEAD_BYTES + body);
  return HEAD_BYTES + body + TAG_BYTES;
}
// Whom it claims to come from. Nothing of it is true before signed() has said so: but it is cheap,
// and in a flood nearly everything ends here.
inline bool head_of(const uint8_t* packet, int n, Head& h) {
  if (n < HEAD_BYTES + TAG_BYTES || n > PACKET_MAX) return false;
  if (packet[0] != 'S' || packet[1] != 'E' || packet[2] != LANGUAGE) return false;
  In in(packet + 3, HEAD_BYTES - 3);
  h.kind = in.u8();
  h.ear = in.u32();
  h.its = in.u32();
  h.ours = in.u32();
  h.count = in.u32();
  return true;
}
// Only with a length that head_of() has accepted. Looks at every byte: the time tells nothing.
inline bool is_signed(const uint8_t* packet, int n, const uint8_t key[KEY_BYTES], Way way) {
  uint8_t tag[TAG_BYTES], other = 0;
  sign(key, way, packet, n - TAG_BYTES, tag);
  for (int i = 0; i < TAG_BYTES; i++)
    other |= static_cast<uint8_t>(tag[i] ^ packet[n - TAG_BYTES + i]);
  return !other;
}

// ------------------------------------------------------------------ the bodies: writing
inline int write(uint8_t* to, const State& s) {
  Out o(to);
  o.u16(s.program);
  o.u8(s.reason);
  o.u8(s.slot);
  o.bytes(s.mac, 6);
  o.bytes(s.point, 6);
  o.u8(s.channel);
  o.u8(static_cast<uint8_t>(s.rssi));
  o.u32(s.up);
  o.u16(s.starts);
  for (uint32_t v : {s.heard, s.measured, s.sent, s.lost}) o.u32(v);
  o.u16(s.free);
  o.u32(s.list);
  o.u8(s.busy);
  o.u8(static_cast<uint8_t>(s.warm));
  return o.length();
}
inline int write(uint8_t* to, const Waves& s, int many) {     // the waves themselves follow
  Out o(to);
  o.u32(s.list);
  o.u64(s.router);
  o.u32(s.router_at);
  o.u32(s.made);
  o.u16(s.lost);
  o.u8(static_cast<uint8_t>(many));
  return o.length();
}
inline int write(uint8_t* to, const Wave& w) {
  Out o(to);
  o.u32(w.at);
  o.u16(w.number);
  o.u8(w.how);
  o.u8(static_cast<uint8_t>(w.rssi));
  o.u8(w.agc);
  o.u8(static_cast<uint8_t>(w.fft));
  o.u8(w.rate);
  o.bytes(w.iq, IQ_BYTES);
  return o.length();
}
inline int write(uint8_t* to, const Give& s) {
  Out o(to);
  o.u16(s.program);
  o.u16(s.first);
  o.u8(s.many);
  return o.length();
}

// ------------------------------------------------------------------ the bodies: reading
// False: it says nothing that belongs to this kind.
inline bool read(const uint8_t* b, int n, State& s) {
  In in(b, n);
  s.program = in.u16();
  s.reason = in.u8();
  s.slot = in.u8();
  in.bytes(s.mac, 6);
  in.bytes(s.point, 6);
  s.channel = in.u8();
  s.rssi = static_cast<int8_t>(in.u8());
  s.up = in.u32();
  s.starts = in.u16();
  for (uint32_t* v : {&s.heard, &s.measured, &s.sent, &s.lost}) *v = in.u32();
  s.free = in.u16();
  s.list = in.u32();
  s.busy = in.u8();
  s.warm = static_cast<int8_t>(in.u8());
  return in.all();
}
inline bool read(const uint8_t* b, int n, Wave& w) {          // exactly one
  In in(b, n);
  w.at = in.u32();
  w.number = in.u16();
  w.how = in.u8();
  w.rssi = static_cast<int8_t>(in.u8());
  w.agc = in.u8();
  w.fft = static_cast<int8_t>(in.u8());
  w.rate = in.u8();
  in.bytes(w.iq, IQ_BYTES);
  return in.all() && w.how < HOWS;
}
inline bool read(const uint8_t* b, int n, Waves& s, int& many) {
  In in(b, n);
  s.list = in.u32();
  s.router = in.u64();
  s.router_at = in.u32();
  s.made = in.u32();
  s.lost = in.u16();
  many = in.u8();
  if (in.more() != many * WAVE_BYTES) return false;
  Wave w;
  for (int i = 0; i < many; i++)
    if (!read(in.rest() + i * WAVE_BYTES, WAVE_BYTES, w)) return false;
  return true;
}
inline bool read(const uint8_t* b, int n, Part& s) {
  In in(b, n);
  s.version = in.u32();
  s.part = in.u8();
  s.parts = in.u8();
  s.many = in.u8();
  return in.more() == s.many * ENTRY_BYTES && s.part < s.parts && s.version;
}
inline Entry entry(const uint8_t* b, int i) { // of a list that read() has accepted
  In in(b + LIST_HEAD + i * ENTRY_BYTES, ENTRY_BYTES);
  Entry e;
  e.number = in.u16();
  e.kind = in.u8();
  in.bytes(e.mac, 6);
  return e;
}
inline bool read(const uint8_t* b, int n, Rate& s) {
  In in(b, n);
  s = {};
  s.on = in.u8();
  s.most = in.u16();
  s.step = in.u8();
  s.many = in.u8();
  if (s.many > BEAMS_MAX) return false;
  for (int i = 0; i < s.many; i++) s.beams[i] = in.u16();
  return in.all();
}
inline bool read(const uint8_t* b, int n, Update& s) {
  In in(b, n);
  s.program = in.u16();
  s.size = in.u32();
  s.piece = in.u16();
  in.bytes(s.sha256, 32);
  return in.all();
}
inline bool read(const uint8_t* b, int n, Give& s) {
  In in(b, n);
  s.program = in.u16();
  s.first = in.u16();
  s.many = in.u8();
  return in.all() && s.many > 0 && s.many <= GIVE_MAX;
}
inline bool read(const uint8_t* b, int n, Piece& s) {
  In in(b, n);
  s.program = in.u16();
  s.index = in.u16();
  s.data = in.rest();
  s.bytes = in.more();
  return s.bytes > 0 && s.bytes <= PIECE_BYTES;
}

// ------------------------------------------------------------------ what the box wrote here
constexpr int SETTINGS_SIZE = 156, SETTINGS_SECTOR = 4096;

struct Settings {
  uint8_t key[KEY_BYTES];
  uint8_t box[4];                             // the box's address: where it is asked first
  uint16_t port;
  uint8_t name_bytes, password_bytes;         // no zero stands behind the two
  uint8_t name[32], password[64];
  char country[2];
  uint8_t point[6];                           // only this access point; zeros: any
};
// False: nothing is written there, or it is damaged, or no ear could work with it.
inline bool read_settings(const uint8_t* sector, int n, Settings& s) {
  if (n < SETTINGS_SIZE + 32) return false;
  uint8_t sum[32], mark[4];
  Sha256 h;
  h.add(sector, SETTINGS_SIZE);
  h.end(sum);
  if (memcmp(sum, sector + SETTINGS_SIZE, sizeof(sum))) return false;
  In in(sector, SETTINGS_SIZE);
  in.bytes(mark, 4);
  const uint16_t kind = in.u16(), size = in.u16();
  in.u32();                                   // the ear's id: it is reckoned from the key
  in.bytes(s.key, KEY_BYTES);
  in.bytes(s.box, 4);
  s.port = in.u16();
  s.name_bytes = in.u8();
  in.bytes(s.name, 32);
  s.password_bytes = in.u8();
  in.bytes(s.password, 64);
  in.bytes(s.country, 2);
  in.bytes(s.point, 6);
  return !memcmp(mark, "SEAR", 4) && kind == 1 && size == SETTINGS_SIZE && s.name_bytes <= 32 &&
         s.password_bytes <= 64 && s.name_bytes > 0 && s.port;
}

}  // namespace ear
