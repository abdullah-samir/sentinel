// Sentinel — © 2026 Abdullah Samir. All rights reserved.
// The ear's logic on this Pi, with a clock that only moves when it is told to: for
// tests/radio/test_ear_mind.py, which plays the box. A command in each line; whatever the ear does
// is said at once, and a line with a dot ends the answer.
//   begin SETTINGS LAST|- REASON STARTS TRIAL | tape FILE | run MS | hear FROM PACKET
//   air 0|1 [ROUTER body]  body: waves for a radar (body_wave) instead of those with a number
//   online 0|1 | full 0|1 | clock US | radio | flash ok|wipe|write|rot | slot BYTES | counts
//   now MS (only before the first begin)
#include "../../src/mind.h"
#include <cmath>
#include <fstream>
#include <iostream>
#include <sstream>
#include "../../../esp-guard/test/host/check.h"
#include "../../../esp-guard/test/standin/src/air.h"
#include "../wave.h"
using namespace ear;

static uint32_t now, skew;                    // ours, milliseconds; the ear's clock begins there
static uint32_t radio_skew = 0x9000;

static std::string hex(const uint8_t* b, size_t n) {
  std::string s;
  char two[3];
  for (size_t i = 0; i < n; i++) { snprintf(two, sizeof(two), "%02x", b[i]); s += two; }
  return s;
}
static Bytes bytes(const std::string& s) {
  Bytes b;
  for (size_t i = 0; i + 1 < s.size(); i += 2)
    b.push_back(static_cast<uint8_t>(strtol(s.substr(i, 2).c_str(), nullptr, 16)));
  return b;
}
static Address address(const std::string& s) {
  Address a = {};
  unsigned ip[4], port;
  if (sscanf(s.c_str(), "%u.%u.%u.%u:%u", ip, ip + 1, ip + 2, ip + 3, &port) != 5) return a;
  for (int i = 0; i < 4; i++) a.ip[i] = static_cast<uint8_t>(ip[i]);
  a.port = static_cast<uint16_t>(port);
  return a;
}
static std::string text(const Address& a) {
  char s[32];
  snprintf(s, sizeof(s), "%u.%u.%u.%u:%u", a.ip[0], a.ip[1], a.ip[2], a.ip[3], a.port);
  return s;
}

static Listen listen;
static bool is_online, is_full, plays, body;
static uint32_t measures_ms;
static std::string flash_does = "ok";
static Bytes slot;

struct Board : Body {
  uint32_t chance() override { return dice(); }
  bool online() override { return is_online; }
  Address everybody() override { return address("192.0.2.255:1"); }
  bool send(const uint8_t* packet, int n, const Address& to) override {
    if (is_full) return false;
    std::cout << "send " << text(to) << " " << hex(packet, static_cast<size_t>(n)) << "\n";
    return true;
  }
  void look(State& s) override {
    s.up = now / 1000;
    s.heard = listen.radio.c.seen;
    s.channel = 6;
    s.free = 99;
  }
  void measure(bool yes) override {
    std::cout << "measure " << yes << "\n";
    listen.measure(yes, now);
    measures_ms = now;
  }
  void welcomed(const Address& a) override { std::cout << "welcomed " << text(a) << "\n"; }
  void listed() override;
  void wifi_anew() override { std::cout << "wifi_anew\n"; }
  void restart(Reason why) override { std::cout << "restart " << int(why) << "\n"; }
  void forget() override { std::cout << "forget\n"; }
  uint32_t room() override { return 0x180000; }
  bool wipe(uint32_t at, uint32_t n) override {
    if (flash_does == "wipe" || at % 4096 || n % 4096) return false;
    if (slot.size() < at + n) slot.resize(at + n);
    memset(&slot[at], 255, n);
    return true;
  }
  bool write(uint32_t at, const uint8_t* from, uint32_t n) override {
    if (flash_does == "write" || at + n > slot.size()) return false;
    for (uint32_t i = 0; i < n; i++) slot[at + i] &= from[i];                 // as a flash does it
    if (flash_does == "rot") slot[at] ^= 1;
    return true;
  }
  bool read(uint32_t at, uint8_t* to, uint32_t n) override {
    if (at + n > slot.size()) return false;
    memcpy(to, &slot[at], n);
    return true;
  }
  bool start_other() override { std::cout << "start_other\n"; return true; }
  void keep_this() override { std::cout << "keep_this\n"; }
  void go_back() override { std::cout << "go_back\n"; }
} board;
static Mind* mind;
void Board::listed() {
  std::cout << "listed " << mind->people.many << "\n";
  listen.listed(mind->people);
}

// ------------------------------------------------------------------ the invented air
static Bytes tape;
static uint32_t frames, frame_nr;             // of the recording; played so far
static size_t at_byte;
static uint64_t due_us;

// Two ways from the sender: a straight one, and one by a body, whose length goes with the shape (24
// are one wave). And the noise of the chip.
static void body_wave(int8_t iq[128], int shape) {
  for (int i = 0; i < 64; i++) {
    const double turn = 2 * M_PI * (shape / 24. + (i < 32 ? i : i - 64) / 40.);
    iq[2 * i] = static_cast<int8_t>(lround(60 + 18 * cos(turn)) + static_cast<int>(roll(5)) - 2);
    iq[2 * i + 1] = static_cast<int8_t>(lround(18 * sin(turn)) + static_cast<int>(roll(5)) - 2);
  }
}
static const AirFrame& peek() { return *reinterpret_cast<const AirFrame*>(&tape[at_byte]); }
// The driver hands over the waves of all frames that wait, and then these frames.
static void play(uint64_t until_us) {
  struct Got { AirFrame f; const uint8_t* b; uint64_t at; uint32_t nr; };
  std::vector<Got> batch;
  while (batch.size() < 8 && due_us + peek().gap_us <= until_us) {
    Got g;
    memcpy(&g.f, &tape[at_byte], sizeof(g.f));
    g.b = &tape[at_byte + sizeof(AirFrame)];
    due_us += g.f.gap_us;
    g.at = due_us;
    g.nr = frame_nr++;
    batch.push_back(g);
    at_byte += sizeof(AirFrame) + ((g.f.kept + 3u) & ~3u);
    if (at_byte >= tape.size()) at_byte = 12;
  }
  if (batch.empty()) return;
  const bool learns = guard::learns(now - measures_ms), on = listen.radio.crowd;
  std::vector<Got> taken;
  for (const Got& g : batch)
    if (g.f.kind == 0 || (on && (g.f.kind == 1 || (g.f.kind == 2 && learns)))) taken.push_back(g);
  for (const Got& g : taken) {
    if (!(g.f.flags & 2) || !on) continue;
    int8_t iq[128];
    if (body) body_wave(iq, g.f.shape);
    else make_wave(iq, g.f.shape, g.nr);
    listen.crowd.wave(static_cast<uint32_t>(g.at) + radio_skew + g.f.late_us, g.f.rssi, iq, 128,
                      true, static_cast<uint8_t>(20 + (body ? 0 : g.f.shape)),
                      static_cast<int8_t>(5 - (body ? 0 : g.f.shape)));
  }
  for (const Got& g : taken) {
    Bytes b(g.b, g.b + g.f.kept);
    b.resize(g.f.sig_len - 4u);
    set_clock(b.data(), g.at);
    guard::Rx r{};
    r.b = at_edge(b);
    r.ms = now;
    r.us = static_cast<uint32_t>(g.at) + radio_skew + g.f.late_us;
    r.len = static_cast<uint16_t>(b.size());
    r.rssi = g.f.rssi;
    r.ch = 6;
    r.speed = g.f.speed;
    r.flags = g.f.flags & 1 ? guard::GROUPED : 0;
    listen.frame(g.f.kind, r, now * 1000 + skew + 150 + roll(400));
  }
}

int main() {
  std::string line, what, a, b, c, d, e;
  listen.begin(12345);
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    a.clear(); b.clear(); c.clear(); d.clear(); e.clear();
    in >> what >> a >> b >> c >> d >> e;
    if (what == "begin") {
      delete mind;
      mind = new Mind(board, listen);
      Settings s;
      const Bytes sector = bytes(a);
      if (!read_settings(sector.data(), static_cast<int>(sector.size()), s)) return 3;
      mind->begin(s, address(b), static_cast<Reason>(atoi(c.c_str())),
                  static_cast<uint16_t>(atoi(d.c_str())), e == "1", now);
    } else if (what == "tape") {
      std::ifstream f(a, std::ios::binary);
      tape.assign(std::istreambuf_iterator<char>(f), {});
      memcpy(&frames, &tape[4], 4);
      at_byte = 12;
      due_us = now * 1000ull;
    } else if (what == "air") {
      plays = a == "1";
      body = c == "body";
      const Bytes point = bytes(b.empty() ? "00005e005301" : b);
      listen.belongs(plays ? point.data() : nullptr);
      if (mind) listen.listed(mind->people);
      while (plays && due_us < now * 1000ull) due_us += 1000000;             // nothing was heard
    } else if (what == "run") {
      for (const uint32_t until = now + static_cast<uint32_t>(atoi(a.c_str())); now != until;) {
        now += std::min(4u, until - now);
        if (plays) for (int k = 0; k < 4; k++) play(now * 1000ull);
        const uint32_t lost =
            listen.gather(mind->people, [](const Heard& h) { mind->take(h, now); });
        mind->left_out(lost);
        mind->turn(now, now * 1000 + skew + 600);              // after the callbacks of play()
      }
    } else if (what == "hear") {
      const Bytes p = bytes(b);
      mind->hear(at_edge(p), static_cast<int>(p.size()), address(a), now);
    } else if (what == "online") {
      is_online = a == "1";
    } else if (what == "full") {
      is_full = a == "1";
    } else if (what == "clock") {
      skew = static_cast<uint32_t>(strtoul(a.c_str(), nullptr, 10)) - now * 1000;
    } else if (what == "now") {
      now = static_cast<uint32_t>(strtoul(a.c_str(), nullptr, 10));
    } else if (what == "radio") {             // its clock begins anew, as with a new Wi-Fi
      radio_skew = static_cast<uint32_t>(-static_cast<int64_t>(now) * 1000);
    } else if (what == "flash") {
      flash_does = a;
    } else if (what == "slot") {
      uint8_t sum[32];
      Sha256 h;
      h.add(slot.data(), static_cast<size_t>(atoi(a.c_str())));
      h.end(sum);
      std::cout << "slot " << hex(sum, 32) << "\n";
    } else if (what == "counts") {
      std::cout << "counts " << mind->refused << " " << mind->sent() << " " << mind->pool.lost
                << " " << listen.measured() << " " << listen.radio.c.seen << "\n";
    }
    std::cout << ". " << now << std::endl;
  }
}
